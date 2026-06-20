import os
from utils import format_duration

STATE_BADGE = {
    "open": ("badge-open", "OPEN"),
}


def generate_html_report(summary, output_file="scan_report.html"):
    open_ports = summary.get("open_ports", [])
    duration = format_duration(summary.get("duration", 0))
    scan_mode = summary.get("scan_mode", "TCP")
    os_guess = summary.get("os_guess", "Unknown")

    port_rows = ""
    for r in sorted(open_ports, key=lambda x: x.port):
        banner_html = f'<span class="banner">{r.banner[:100]}</span>' if r.banner else '<span class="no-banner">—</span>'
        port_rows += f"""
        <tr>
            <td><span class="port-num">{r.port}</span></td>
            <td><span class="badge-open">OPEN</span></td>
            <td><span class="protocol">{r.protocol}</span></td>
            <td><strong>{r.service}</strong></td>
            <td>{banner_html}</td>
            <td>{r.timestamp}</td>
        </tr>"""

    if not port_rows:
        port_rows = """
        <tr>
            <td colspan="6" style="text-align:center; color:#888; padding:30px;">
                No open ports found
            </td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Port Scan Report — {summary['target']}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', 'Consolas', monospace;
    background: #0d1117;
    color: #c9d1d9;
    min-height: 100vh;
  }}
  header {{
    background: linear-gradient(135deg, #161b22, #1f2937);
    border-bottom: 1px solid #30363d;
    padding: 24px 40px;
  }}
  header h1 {{
    font-size: 1.6rem;
    color: #58a6ff;
    letter-spacing: 2px;
    text-transform: uppercase;
  }}
  header p {{ color: #8b949e; margin-top: 4px; font-size: 0.85rem; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 32px 40px; }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 32px;
  }}
  .meta-card {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 18px 20px;
  }}
  .meta-card .label {{ font-size: 0.75rem; color: #8b949e; text-transform: uppercase; letter-spacing: 1px; }}
  .meta-card .value {{ font-size: 1.4rem; font-weight: 700; margin-top: 6px; }}
  .open-val {{ color: #3fb950; }}
  .closed-val {{ color: #f85149; }}
  .filtered-val {{ color: #d29922; }}
  .neutral-val {{ color: #58a6ff; }}
  .section-title {{
    font-size: 1rem;
    color: #58a6ff;
    text-transform: uppercase;
    letter-spacing: 2px;
    margin-bottom: 16px;
    padding-bottom: 8px;
    border-bottom: 1px solid #30363d;
  }}
  table {{ width: 100%; border-collapse: collapse; }}
  thead th {{
    background: #1c2128;
    color: #8b949e;
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    padding: 12px 16px;
    text-align: left;
    border-bottom: 1px solid #30363d;
  }}
  tbody tr {{
    border-bottom: 1px solid #21262d;
    transition: background 0.15s;
  }}
  tbody tr:hover {{ background: #1c2128; }}
  tbody td {{
    padding: 12px 16px;
    font-size: 0.9rem;
    vertical-align: middle;
  }}
  .port-num {{ color: #79c0ff; font-weight: 700; font-family: monospace; font-size: 1rem; }}
  .badge-open {{
    background: #0d3b1f;
    color: #3fb950;
    border: 1px solid #238636;
    padding: 3px 10px;
    border-radius: 12px;
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 1px;
  }}
  .protocol {{
    background: #1f2d40;
    color: #58a6ff;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 0.78rem;
  }}
  .banner {{ color: #8b949e; font-family: monospace; font-size: 0.8rem; }}
  .no-banner {{ color: #3d444d; }}
  footer {{
    text-align: center;
    padding: 24px;
    color: #3d444d;
    font-size: 0.78rem;
    border-top: 1px solid #21262d;
    margin-top: 40px;
  }}
</style>
</head>
<body>
<header>
  <h1>⬡ Port Scan Report</h1>
  <p>Generated: {summary['scan_date']} &nbsp;|&nbsp; Mode: {scan_mode} &nbsp;|&nbsp; Tool: Python Port Scanner v2.1</p>
</header>
<div class="container">
  <div class="meta-grid">
    <div class="meta-card">
      <div class="label">Target</div>
      <div class="value neutral-val" style="font-size:1rem;">{summary['hostname']}</div>
    </div>
    <div class="meta-card">
      <div class="label">IP Address</div>
      <div class="value neutral-val" style="font-size:1rem;">{summary['ip']}</div>
    </div>
    <div class="meta-card">
      <div class="label">OS Guess</div>
      <div class="value neutral-val" style="font-size:1rem;">{os_guess}</div>
    </div>
    <div class="meta-card">
      <div class="label">Open Ports</div>
      <div class="value open-val">{summary['open']}</div>
    </div>
    <div class="meta-card">
      <div class="label">Closed</div>
      <div class="value closed-val">{summary['closed']}</div>
    </div>
    <div class="meta-card">
      <div class="label">Filtered</div>
      <div class="value filtered-val">{summary['filtered']}</div>
    </div>
    <div class="meta-card">
      <div class="label">Scan Duration</div>
      <div class="value neutral-val" style="font-size:1rem;">{duration}</div>
    </div>
  </div>

  <div class="section-title">Open Ports — Detailed Results</div>
  <table>
    <thead>
      <tr>
        <th>Port</th>
        <th>State</th>
        <th>Protocol</th>
        <th>Service</th>
        <th>Banner</th>
        <th>Time</th>
      </tr>
    </thead>
    <tbody>
      {port_rows}
    </tbody>
  </table>
</div>
<footer>
  Python Port Scanner — Educational &amp; Internship Project &nbsp;|&nbsp;
  Total Ports Scanned: {summary['total_scanned']}
</footer>
</body>
</html>"""

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"\n  [✓] HTML Report saved: {os.path.abspath(output_file)}")
    return output_file


def print_terminal_report(summary):
    open_ports = summary.get("open_ports", [])
    duration = format_duration(summary.get("duration", 0))
    scan_mode = summary.get("scan_mode", "TCP")
    os_guess = summary.get("os_guess", "Unknown")

    print("\n" + "="*60)
    print("  SCAN RESULTS")
    print("="*60)
    print(f"  Host     : {summary['hostname']} ({summary['ip']})")
    print(f"  Mode     : {scan_mode}")
    if scan_mode == "AGGRESSIVE":
        print(f"  OS Guess : {os_guess}")
    print(f"  Scanned  : {summary['total_scanned']} ports")
    print(f"  Duration : {duration}")
    print(f"  Date     : {summary['scan_date']}")
    print("-"*60)
    print(f"  {'PORT':<10} {'STATE':<12} {'SERVICE':<16} {'BANNER'}")
    print("-"*60)

    if open_ports:
        for r in sorted(open_ports, key=lambda x: x.port):
            banner_short = r.banner[:40] + "..." if len(r.banner) > 40 else r.banner
            print(f"  {str(r.port)+'/'+r.protocol:<10} {'OPEN':<12} {r.service:<16} {banner_short}")
    else:
        print("  No open ports found.")

    print("-"*60)
    print(f"  Open: {summary['open']}  |  Closed: {summary['closed']}  |  Filtered: {summary['filtered']}")
    print("="*60)