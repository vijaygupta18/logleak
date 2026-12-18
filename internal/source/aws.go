package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// AWSConfig holds options shared by S3 and CloudWatch Logs. Credentials come
// from the standard AWS chain (env, profile, SSO, instance role).
type AWSConfig struct {
	Region   string
	Profile  string
	Endpoint string // custom endpoint (MinIO, LocalStack); S3 then uses path-style
}

func loadAWS(ctx context.Context, c AWSConfig) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if c.Region != "" {
		opts = append(opts, awsconfig.WithRegion(c.Region))
	}
	if c.Profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(c.Profile))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

// S3Object is one object to scan.
type S3Object struct {
	Bucket, Key string
	Service     string
}

// S3Reader lists and reads objects. It only calls ListObjectsV2 and GetObject.
type S3Reader struct {
	client *s3.Client
}

// NewS3Reader builds a reader from the default AWS credential chain.
func NewS3Reader(ctx context.Context, c AWSConfig) (*S3Reader, error) {
	cfg, err := loadAWS(ctx, c)
	if err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		// Validate checksums only when S3 sends them, and do not log when it doesn't.
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
		o.DisableLogOutputChecksumValidationSkipped = true
		if c.Endpoint != "" {
			o.BaseEndpoint = aws.String(c.Endpoint)
			o.UsePathStyle = true
		}
	})
	return &S3Reader{client: client}, nil
}

// ParseS3URI splits s3://bucket/prefix.
func ParseS3URI(uri string) (bucket, prefix string, err error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return "", "", fmt.Errorf("want s3://bucket/prefix, got %q", uri)
	}
	return u.Host, strings.TrimPrefix(u.Path, "/"), nil
}

// List returns up to max objects under uri. When there are more, it samples
// evenly across the listing (listing stops after 200k keys) so that a scan
// covers old and new logs rather than only the first prefix.
func (r *S3Reader) List(ctx context.Context, uri string, max int) ([]S3Object, error) {
	bucket, prefix, err := ParseS3URI(uri)
	if err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 1000
	}
	var keys []string
	p := s3.NewListObjectsV2Paginator(r.client, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String(prefix)})
	for p.HasMorePages() && len(keys) < 200_000 {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("s3 list %s: %w", uri, err)
		}
		for _, o := range page.Contents {
			k := aws.ToString(o.Key)
			if strings.HasSuffix(k, "/") || aws.ToInt64(o.Size) == 0 {
				continue
			}
			keys = append(keys, k)
		}
	}
	keys = sampleEvenly(keys, max)
	out := make([]S3Object, len(keys))
	for i, k := range keys {
		out[i] = S3Object{Bucket: bucket, Key: k, Service: ServiceFromObjectKey(k, prefix)}
	}
	return out, nil
}

// Read streams the lines of one object (gzip detected automatically).
func (r *S3Reader) Read(ctx context.Context, o S3Object, limit int64, fn func(line []byte)) error {
	res, err := r.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(o.Bucket), Key: aws.String(o.Key)})
	if err != nil {
		return fmt.Errorf("s3 get s3://%s/%s: %w", o.Bucket, o.Key, err)
	}
	defer res.Body.Close()
	gz := strings.HasSuffix(o.Key, ".gz") || aws.ToString(res.ContentEncoding) == "gzip"
	if err := ReadLinesFrom(res.Body, gz, limit, fn); err != nil {
		return fmt.Errorf("s3://%s/%s: %w", o.Bucket, o.Key, err)
	}
	return nil
}

func sampleEvenly(keys []string, max int) []string {
	if len(keys) <= max {
		return keys
	}
	out := make([]string, 0, max)
	step := float64(len(keys)) / float64(max)
	for i := 0; i < max; i++ {
		out = append(out, keys[int(float64(i)*step)])
	}
	return out
}

var noiseSegment = regexp.MustCompile(`(?i)^(\d+|\d{4}-\d{2}(-\d{2})?|[a-z]{2}-[a-z]+-\d|logs?|awslogs|dt=.*|date=.*|year=.*|month=.*|day=.*|hour=.*|[0-9a-f]{8,}|[0-9a-f-]{36})$`)

// ServiceFromObjectKey guesses the service from an object key, skipping date
// partitions and account/region segments:
// "logs/payments-api/2026/12/18/part-0001.gz" -> "payments-api".
func ServiceFromObjectKey(key, prefix string) string {
	rel := strings.TrimPrefix(key, prefix)
	dir := path.Dir(strings.TrimPrefix(rel, "/"))
	segs := strings.Split(dir, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if s := segs[i]; s != "" && s != "." && !noiseSegment.MatchString(s) {
			return s
		}
	}
	if p := strings.Trim(prefix, "/"); p != "" {
		if s := path.Base(p); !noiseSegment.MatchString(s) {
			return s
		}
	}
	return ServiceFromPath(key)
}

// CloudWatchConfig describes a read-only scan of CloudWatch Logs.
type CloudWatchConfig struct {
	AWSConfig
	Groups []string // names, or prefixes ending in '*'
	Since  time.Duration
	Limit  int64 // events per log group (default 100k)
}

// ScanCloudWatch reads events from log groups (names, or prefixes ending in
// '*'). It only calls DescribeLogGroups and FilterLogEvents.
func ScanCloudWatch(ctx context.Context, c CloudWatchConfig, fn func(group string, ts time.Time, message string)) error {
	cfg, err := loadAWS(ctx, c.AWSConfig)
	if err != nil {
		return err
	}
	client := cloudwatchlogs.NewFromConfig(cfg, func(o *cloudwatchlogs.Options) {
		if c.Endpoint != "" {
			o.BaseEndpoint = aws.String(c.Endpoint)
		}
	})
	if c.Limit <= 0 {
		c.Limit = 100_000
	}
	if c.Since <= 0 {
		c.Since = 24 * time.Hour
	}
	var groups []string
	for _, g := range c.Groups {
		if !strings.HasSuffix(g, "*") {
			groups = append(groups, g)
			continue
		}
		p := cloudwatchlogs.NewDescribeLogGroupsPaginator(client, &cloudwatchlogs.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(strings.TrimSuffix(g, "*"))})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return fmt.Errorf("cloudwatch describe %s: %w", g, err)
			}
			for _, lg := range page.LogGroups {
				groups = append(groups, aws.ToString(lg.LogGroupName))
			}
		}
	}
	if len(groups) == 0 {
		return errors.New("cloudwatch: no log groups matched")
	}
	start := time.Now().Add(-c.Since).UnixMilli()
	for _, g := range groups {
		var n int64
		p := cloudwatchlogs.NewFilterLogEventsPaginator(client, &cloudwatchlogs.FilterLogEventsInput{
			LogGroupName: aws.String(g), StartTime: aws.Int64(start),
		})
		for p.HasMorePages() && n < c.Limit {
			page, err := p.NextPage(ctx)
			if err != nil {
				return fmt.Errorf("cloudwatch filter %s: %w", g, err)
			}
			for _, e := range page.Events {
				fn(g, time.UnixMilli(aws.ToInt64(e.Timestamp)).UTC(), aws.ToString(e.Message))
				if n++; n >= c.Limit {
					break
				}
			}
		}
	}
	return nil
}

// ServiceFromLogGroup: "/aws/lambda/payments-api" -> "payments-api", "/ecs/kyc-service" -> "kyc-service".
func ServiceFromLogGroup(g string) string {
	segs := strings.Split(strings.Trim(g, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if !noiseSegment.MatchString(segs[i]) {
			return segs[i]
		}
	}
	return g
}
