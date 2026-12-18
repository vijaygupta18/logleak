package report

import (
	"html/template"
	"io"
	"sort"
	"time"

	"github.com/vijaygupta18/logleak/internal/detect"
)

type htmlRow struct {
	Severity, Service, Field, Type, Confidence, First, Last, Sample string
	Hits                                                            int64
	Distinct                                                        int
	New                                                             bool
	SevRank                                                         int
}

type htmlGroup struct {
	Name               string
	Leaks, Critical    int
	Distinct           int
	Hits               int64
	BarPct             float64
	TopTypes           []string
	SeverityByCritical string
}

type htmlData struct {
	Generated, Duration                string
	Records, Bytes                     string
	Sources, Leaks, Services, Critical int
	Distinct                           string
	Rows                               []htmlRow
	ByService, ByType                  []htmlGroup
	Rejected                           string
	Hidden, Ignored, NewCount          int
	HasBaseline                        bool
}

// WriteHTML writes a self-contained HTML report (no external assets).
func WriteHTML(w io.Writer, r Report) error {
	d := htmlData{
		Generated: r.GeneratedAt.UTC().Format("2 Jan 2006, 15:04 MST"),
		Duration:  r.Duration.Round(time.Millisecond).String(),
		Records:   num(r.Stats.Records), Bytes: bytesHuman(r.Stats.Bytes), Sources: r.Stats.Sources,
		Leaks: len(r.Findings), Hidden: r.Hidden, Ignored: r.Ignored, HasBaseline: r.New != nil,
	}
	svc := map[string]*htmlGroup{}
	typ := map[detect.Type]*htmlGroup{}
	svcTypes := map[string]map[string]bool{}
	total := 0
	for _, f := range r.Findings {
		isNew := r.New != nil && r.New[f.Key]
		if isNew {
			d.NewCount++
		}
		d.Rows = append(d.Rows, htmlRow{
			Severity: f.Severity.String(), SevRank: int(f.Severity), Service: f.Service, Field: f.Field, Type: string(f.Type),
			Confidence: f.Confidence.String(), Hits: f.Hits, Distinct: f.Distinct(), New: isNew,
			First: fmtTime(f.First, "2006-01-02"), Last: fmtTime(f.Last, "2006-01-02"), Sample: f.Sample,
		})
		g := svc[f.Service]
		if g == nil {
			g = &htmlGroup{Name: f.Service}
			svc[f.Service] = g
			svcTypes[f.Service] = map[string]bool{}
		}
		g.Leaks++
		g.Distinct += f.Distinct()
		g.Hits += f.Hits
		if f.Severity == detect.SevCritical {
			g.Critical++
			d.Critical++
		}
		if !svcTypes[f.Service][string(f.Type)] {
			svcTypes[f.Service][string(f.Type)] = true
			g.TopTypes = append(g.TopTypes, string(f.Type))
		}
		tg := typ[f.Type]
		if tg == nil {
			tg = &htmlGroup{Name: string(f.Type), SeverityByCritical: detect.SeverityOf(f.Type).String()}
			typ[f.Type] = tg
		}
		tg.Leaks++
		tg.Distinct += f.Distinct()
		tg.Hits += f.Hits
		total += f.Distinct()
	}
	d.Services = len(svc)
	d.Distinct = num(int64(total))
	for _, g := range svc {
		d.ByService = append(d.ByService, *g)
	}
	sort.Slice(d.ByService, func(i, j int) bool {
		a, b := d.ByService[i], d.ByService[j]
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		return a.Distinct > b.Distinct
	})
	max := 1
	for _, t := range detect.AllTypes {
		if g := typ[t]; g != nil {
			d.ByType = append(d.ByType, *g)
			if g.Distinct > max {
				max = g.Distinct
			}
		}
	}
	for i := range d.ByType {
		d.ByType[i].BarPct = 100 * float64(d.ByType[i].Distinct) / float64(max)
	}
	var rej []string
	for _, t := range detect.AllTypes {
		if n := r.Stats.Rejected[t]; n > 0 {
			rej = append(rej, num(n)+" "+string(t))
		}
	}
	if len(rej) > 0 {
		d.Rejected = joinDot(rej)
	}
	return htmlTmpl.Execute(w, d)
}

func joinDot(s []string) string {
	out := ""
	for i, p := range s {
		if i > 0 {
			out += " · "
		}
		out += p
	}
	return out
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>logleak report · {{.Generated}}</title>
<style>
:root{--bg:#f7f7f5;--card:#fff;--ink:#1c1c1a;--muted:#6b6b66;--line:#e6e5e0;--crit:#c2362b;--high:#b8660b;--med:#2f6f9f;--new:#6b3fa0;--ok:#2e7d4f}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1d1d1b;--ink:#ecebe6;--muted:#9c9b95;--line:#2e2e2b;--crit:#ef6b5f;--high:#e59a3e;--med:#6aa9d8;--new:#b48ae0;--ok:#5fbf86}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:22px;margin:0 0 4px;letter-spacing:-.01em}
h2{font-size:15px;margin:32px 0 12px}
.sub{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:26px;font-weight:650;margin-top:2px;font-variant-numeric:tabular-nums}
.card.crit .v{color:var(--crit)}.card.new .v{color:var(--new)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media (max-width:820px){.grid2{grid-template-columns:1fr}}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.bar{display:grid;grid-template-columns:130px 1fr 64px;align-items:center;gap:10px;margin:6px 0}
.bar .track{height:8px;background:var(--line);border-radius:4px;overflow:hidden}
.bar .fill{height:100%;border-radius:4px}
.bar .n{text-align:right;font-variant-numeric:tabular-nums;color:var(--muted)}
.fill.critical{background:var(--crit)}.fill.high{background:var(--high)}.fill.medium{background:var(--med)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.03em;cursor:pointer;user-select:none;white-space:nowrap}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tr:last-child td{border-bottom:0}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}
.tag{display:inline-block;padding:0 6px;border-radius:4px;font-size:11px;font-weight:700;color:var(--new);border:1px solid var(--new);margin-left:6px}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 10px}
.tools input{flex:1;min-width:200px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)}
.chip{padding:5px 10px;border:1px solid var(--line);border-radius:999px;background:var(--card);color:var(--ink);cursor:pointer;font-size:13px}
.chip[aria-pressed=true]{border-color:var(--ink);font-weight:600}
.notes{margin-top:20px;color:var(--muted);font-size:13px}
.empty{padding:28px;text-align:center;color:var(--ok);font-weight:600}
</style>
</head>
<body>
<main>
<h1>Personal data in logs</h1>
<div class="sub">logleak report · {{.Generated}} · {{.Records}} records · {{.Bytes}} · {{.Sources}} source(s) · {{.Duration}}</div>

<div class="cards">
  <div class="card"><div class="k">Leaks</div><div class="v">{{.Leaks}}</div></div>
  <div class="card crit"><div class="k">Critical</div><div class="v">{{.Critical}}</div></div>
  <div class="card"><div class="k">Services affected</div><div class="v">{{.Services}}</div></div>
  <div class="card"><div class="k">Distinct values exposed</div><div class="v">{{.Distinct}}</div></div>
  {{if .HasBaseline}}<div class="card new"><div class="k">New since baseline</div><div class="v">{{.NewCount}}</div></div>{{end}}
</div>

{{if .Rows}}
<div class="grid2">
  <div>
    <h2>By type</h2>
    <div class="panel">
    {{range .ByType}}<div class="bar"><code>{{.Name}}</code><div class="track"><div class="fill {{.SeverityByCritical}}" style="width:{{printf "%.1f" .BarPct}}%"></div></div><div class="n">{{.Distinct}}</div></div>{{end}}
    </div>
  </div>
  <div>
    <h2>By service</h2>
    <table>
      <thead><tr><th>Service</th><th class="num">Leaks</th><th class="num">Critical</th><th class="num">Distinct</th><th>Types</th></tr></thead>
      <tbody>{{range .ByService}}<tr><td>{{.Name}}</td><td class="num">{{.Leaks}}</td><td class="num">{{.Critical}}</td><td class="num">{{.Distinct}}</td><td>{{range $i, $t := .TopTypes}}{{if $i}}, {{end}}{{$t}}{{end}}</td></tr>{{end}}</tbody>
    </table>
  </div>
</div>

<h2>Findings</h2>
<div class="tools">
  <input id="q" type="search" placeholder="Filter by service, field or type" aria-label="Filter findings">
  <button class="chip" data-sev="all" aria-pressed="true">All</button>
  <button class="chip" data-sev="critical" aria-pressed="false">Critical</button>
  <button class="chip" data-sev="high" aria-pressed="false">High</button>
  <button class="chip" data-sev="medium" aria-pressed="false">Medium</button>
  {{if .HasBaseline}}<button class="chip" data-sev="new" aria-pressed="false">New only</button>{{end}}
</div>
<table id="findings">
  <thead><tr>
    <th data-k="0">Severity</th><th data-k="1">Service</th><th data-k="2">Field</th><th data-k="3">Type</th>
    <th data-k="4" class="num">Hits</th><th data-k="5" class="num">Distinct</th><th data-k="6">Confidence</th>
    <th data-k="7">First seen</th><th data-k="8">Last seen</th><th>Masked sample</th>
  </tr></thead>
  <tbody>
  {{range .Rows}}<tr data-sev="{{.Severity}}" data-new="{{.New}}">
    <td data-v="{{.SevRank}}"><span class="sev {{.Severity}}">{{.Severity}}</span>{{if .New}}<span class="tag">NEW</span>{{end}}</td>
    <td>{{.Service}}</td><td><code>{{.Field}}</code></td><td>{{.Type}}</td>
    <td class="num" data-v="{{.Hits}}">{{.Hits}}</td><td class="num" data-v="{{.Distinct}}">{{.Distinct}}</td>
    <td>{{.Confidence}}</td><td>{{.First}}</td><td>{{.Last}}</td><td><code>{{.Sample}}</code></td>
  </tr>{{end}}
  </tbody>
</table>
{{else}}
<div class="panel empty" style="margin-top:24px">No personal data found.</div>
{{end}}

<div class="notes">
  {{if .Rejected}}<div>Filtered out by checksum, issuer or allow-list validation: {{.Rejected}}.</div>{{end}}
  {{if .Hidden}}<div>{{.Hidden}} low-confidence finding(s) hidden (they look like IDs). Re-run with <code>--min-confidence low</code> to see them.</div>{{end}}
  {{if .Ignored}}<div>{{.Ignored}} finding(s) ignored by your ignore rules.</div>{{end}}
  <div>Values are masked. logleak never writes raw personal data to its output.</div>
</div>
</main>
<script>
(function(){
  var rows=[].slice.call(document.querySelectorAll('#findings tbody tr'));
  var q=document.getElementById('q'), sev='all';
  function apply(){
    var s=(q&&q.value||'').toLowerCase();
    rows.forEach(function(r){
      var okSev = sev==='all' || (sev==='new' ? r.dataset.new==='true' : r.dataset.sev===sev);
      var okQ = !s || r.textContent.toLowerCase().indexOf(s)>=0;
      r.style.display = okSev&&okQ ? '' : 'none';
    });
  }
  if(q) q.addEventListener('input',apply);
  [].forEach.call(document.querySelectorAll('.chip'),function(b){
    b.addEventListener('click',function(){
      sev=b.dataset.sev;
      [].forEach.call(document.querySelectorAll('.chip'),function(c){c.setAttribute('aria-pressed',String(c===b))});
      apply();
    });
  });
  var dir={};
  [].forEach.call(document.querySelectorAll('#findings th[data-k]'),function(th){
    th.addEventListener('click',function(){
      var k=+th.dataset.k, d=dir[k]=!dir[k], body=th.closest('table').tBodies[0];
      rows.sort(function(a,b){
        var x=a.cells[k], y=b.cells[k];
        var xv=x.dataset.v!==undefined?+x.dataset.v:x.textContent, yv=y.dataset.v!==undefined?+y.dataset.v:y.textContent;
        return (xv<yv?-1:xv>yv?1:0)*(d?-1:1);
      }).forEach(function(r){body.appendChild(r)});
    });
  });
})();
</script>
</body>
</html>
`))
