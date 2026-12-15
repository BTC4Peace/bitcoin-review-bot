"""Zero-JS-framework HTML5 dashboard renderer with strict escaping and crash privacy."""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from typing import Any
from urllib.parse import quote


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _as_mapping(item: Any) -> Mapping[str, Any]:
    if isinstance(item, Mapping):
        return item
    if is_dataclass(item) and not isinstance(item, type):
        return asdict(item)
    return {}


def _status_badge_class(status_text: str) -> str:
    low = (status_text or "").strip().lower()
    if low in ("ready", "running", "ok", "promoted"):
        return "badge-ok"
    if "unavailable_seccomp" in low or "paused" in low or "skipped" in low or "disabled" in low:
        return "badge-warn"
    if "error" in low or "failed" in low or "blocked" in low:
        return "badge-err"
    return "badge-neutral"


def render_dashboard(
    status_payload: Mapping[str, Any],
    crashes: Sequence[Any] = (),
    *,
    authorized: bool = False,
) -> str:
    """Render HTML5 status dashboard.

    Private crash rows, signatures, repro commands, and artifact download links are
    rendered ONLY when `authorized=True`.
    """
    overall_status = str(status_payload.get("status") or "unknown")
    version = str(status_payload.get("version") or "0.1.0")
    paused = bool(status_payload.get("paused_for_audit_worker"))
    pause_reason = str(status_payload.get("pause_reason") or "")
    target_sha = str(status_payload.get("target_sha") or "")
    ref_label = str(status_payload.get("ref_label") or status_payload.get("target_branch") or "master")
    tree_hash = str(status_payload.get("tree_hash") or "")
    last_sync_at = str(status_payload.get("last_sync_at") or "")
    last_error = str(status_payload.get("last_error") or "")
    raw_build_errors = status_payload.get("build_errors")
    build_errors = raw_build_errors if isinstance(raw_build_errors, Mapping) else {}
    crashes_count = int(status_payload.get("crashes_count") or 0)
    llm_enabled = bool(status_payload.get("llm_enabled"))

    override = status_payload.get("override")
    ov_map = override if isinstance(override, Mapping) else {}
    ov_active = bool(ov_map.get("active"))

    aw = status_payload.get("audit_worker")
    aw_map = aw if isinstance(aw, Mapping) else {}

    tel = status_payload.get("telemetry")
    tel_map = tel if isinstance(tel, Mapping) else {}
    tel_cur = tel_map.get("current")
    tel_cur_map = tel_cur if isinstance(tel_cur, Mapping) else {}
    tel_rec = tel_map.get("recent_summary")
    tel_rec_map = tel_rec if isinstance(tel_rec, Mapping) else {}
    tel_bits: list[str] = []
    cur_cpu = tel_cur_map.get("cpu_temp_c")
    cur_sensor = str(tel_cur_map.get("cpu_sensor") or "")
    if isinstance(cur_cpu, (int, float)):
        tel_bits.append(
            f"CPU <code>{float(cur_cpu):.1f}&deg;C</code>"
            + (f" ({_esc(cur_sensor)})" if cur_sensor else "")
        )
    peak_cpu = tel_rec_map.get("peak_cpu_temp_c")
    if isinstance(peak_cpu, (int, float)):
        tel_bits.append(f"peak <code>{float(peak_cpu):.1f}&deg;C</code>")
    cur_nvme = tel_cur_map.get("nvme_temp_c")
    if isinstance(cur_nvme, (int, float)):
        tel_bits.append(f"NVMe <code>{float(cur_nvme):.1f}&deg;C</code>")
    cur_load = tel_cur_map.get("load_1m")
    if isinstance(cur_load, (int, float)):
        tel_bits.append(f"load <code>{float(cur_load):.2f}</code>")
    cur_avail = tel_cur_map.get("mem_avail_mb")
    if isinstance(cur_avail, (int, float)):
        tel_bits.append(f"avail <code>{float(cur_avail) / 1024.0:.1f} GB</code>")
    telemetry_html = " | ".join(tel_bits) if tel_bits else '<span class="muted">n/a</span>'

    engines = status_payload.get("engines")
    eng_map = engines if isinstance(engines, Mapping) else {}

    tier_stats = status_payload.get("tier_stats")
    tier_map = tier_stats if isinstance(tier_stats, Mapping) else {}

    campaign = status_payload.get("campaign")
    camp_map = campaign if isinstance(campaign, Mapping) else {}

    coverage = status_payload.get("coverage")
    cov_map = coverage if isinstance(coverage, Mapping) else {}
    cov_reports = cov_map.get("reports") if isinstance(cov_map.get("reports"), Sequence) else []

    engine_rows: list[str] = []
    for eng_name in ("ephyra", "afl", "honggfuzz", "libfuzzer", "replay"):
        info = eng_map.get(eng_name)
        emap = info if isinstance(info, Mapping) else {}
        st = str(emap.get("status") or ("enabled" if emap.get("enabled") else "disabled"))
        badge_cls = _status_badge_class(st)
        slots_run = int(emap.get("slots_run") or 0)
        execs = int(emap.get("execs") or 0)
        c_found = int(emap.get("crashes_found") or 0)
        last_tgt = str(emap.get("last_target") or "-")
        engine_rows.append(
            "<tr>"
            f"<td><code>{_esc(eng_name)}</code></td>"
            f"<td><span class=\"badge {badge_cls}\">{_esc(st)}</span></td>"
            f"<td>{slots_run}</td>"
            f"<td>{execs}</td>"
            f"<td>{c_found}</td>"
            f"<td><code>{_esc(last_tgt)}</code></td>"
            "</tr>"
        )

    cov_links_html = "<p class=\"muted\">No coverage reports generated yet.</p>"
    if cov_reports:
        items = []
        for rep in cov_reports:
            rep_name = str(rep)
            href = f"/coverage/{quote(rep_name, safe='/')}"
            items.append(f"<li><a href=\"{_esc(href)}\">{_esc(rep_name)}</a></li>")
        cov_links_html = "<ul>" + "".join(items) + "</ul>"

    if authorized:
        crash_rows: list[str] = []
        for raw_rec in crashes:
            rec = _as_mapping(raw_rec)
            cid = str(rec.get("crash_id") or "")
            if not cid:
                continue
            eng = str(rec.get("engine") or "")
            tgt = str(rec.get("target") or "")
            sha = str(rec.get("target_sha") or "")[:12]
            r_lbl = str(rec.get("ref_label") or "")
            sig = str(rec.get("signature") or "")
            seen = int(rec.get("seen_count") or 1)
            disc = str(rec.get("discovered_at") or "")
            repro = str(rec.get("repro_cmd") or "")

            qid = quote(cid, safe="")
            links = [f"<a href=\"/v1/crashes/{_esc(qid)}/artifact/trace.txt\">trace.txt</a>"]
            if eng == "ephyra":
                links.append(
                    f"<a href=\"/v1/crashes/{_esc(qid)}/artifact/ephyra_replay.txt\">ephyra_replay.txt</a>"
                )
            else:
                links.append(
                    f"<a href=\"/v1/crashes/{_esc(qid)}/artifact/reproducer.bin\">reproducer.bin</a>"
                )
            crash_rows.append(
                "<tr>"
                f"<td><code>{_esc(cid)}</code></td>"
                f"<td>{_esc(eng)}</td>"
                f"<td><code>{_esc(tgt)}</code></td>"
                f"<td><code>{_esc(sha)}</code> / {_esc(r_lbl)}</td>"
                f"<td><code>{_esc(sig)}</code></td>"
                f"<td>{seen}</td>"
                f"<td>{_esc(disc)}</td>"
                f"<td><code>{_esc(repro)}</code></td>"
                f"<td>{' | '.join(links)}</td>"
                "</tr>"
            )

        if crash_rows:
            crashes_section_html = (
                "<table>"
                "<thead><tr>"
                "<th>Crash ID</th><th>Engine</th><th>Target</th><th>Ref</th>"
                "<th>Signature</th><th>Seen</th><th>Discovered</th><th>Repro</th><th>Artifacts</th>"
                "</tr></thead>"
                f"<tbody>{''.join(crash_rows)}</tbody>"
                "</table>"
            )
        else:
            crashes_section_html = "<p class=\"muted\">No crashes recorded yet.</p>"
    else:
        crashes_section_html = (
            "<p class=\"notice\">"
            f"Aggregate crashes recorded: <strong>{crashes_count}</strong>. "
            "Private crash details, signatures, repro commands, and artifact downloads are hidden "
            "until authenticated."
            "</p>"
        )

    ov_html = (
        f"<span class=\"badge badge-warn\">ACTIVE: {_esc(ov_map.get('ref_label', ''))} "
        f"(expires {_esc(ov_map.get('expires_at', ''))})</span>"
        if ov_active
        else "<span class=\"badge badge-neutral\">none (tracking default branch)</span>"
    )

    aw_badge = (
        f"<span class=\"badge badge-warn\">PAUSED ({_esc(pause_reason or 'audit-worker busy')})</span>"
        if paused
        else (
            "<span class=\"badge badge-ok\">idle / unblocked</span>"
            if aw_map.get("configured")
            else "<span class=\"badge badge-neutral\">standalone (no audit-worker URL)</span>"
        )
    )

    build_err_details = ""
    if build_errors:
        items = [
            f"<li><strong>{_esc(preset)}</strong>: <code>{_esc(msg)}</code></li>"
            for preset, msg in sorted(build_errors.items())
        ]
        build_err_details = (
            "<details style=\"margin-top:8px;\"><summary>Build error details</summary>"
            f"<ul>{''.join(items)}</ul></details>"
        )

    err_banner = (
        f"<div class=\"alert\">Last error: <code>{_esc(last_error)}</code>{build_err_details}</div>"
        if last_error
        else ""
    )

    tier_a_pct = float(tier_map.get("tier_a_share") or 0.0) * 100.0
    spent_usd = float(camp_map.get("spent_usd") or 0.0)
    max_usd = float(camp_map.get("max_usd") or 0.0)
    best_cov = float(camp_map.get("best_coverage_pct") or 0.0)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bitcoin Fuzz Lab</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #0f1419; color: #e6edf3; }}
  h1, h2 {{ margin: 0 0 12px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; margin-bottom: 20px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 14px; }}
  th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #21262d; vertical-align: top; }}
  th {{ color: #8b949e; }}
  code {{ background: #0d1117; padding: 2px 5px; border-radius: 4px; font-size: 12px; word-break: break-all; }}
  a {{ color: #58a6ff; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; }}
  .badge-ok {{ background: #1f4d2e; color: #7ee787; }}
  .badge-warn {{ background: #4d3800; color: #f2cc60; }}
  .badge-err {{ background: #5a1d24; color: #ff7b72; }}
  .badge-neutral {{ background: #21262d; color: #8b949e; }}
  .muted {{ color: #8b949e; }}
  .notice {{ background: #1c2128; border: 1px solid #30363d; padding: 12px; border-radius: 6px; }}
  .alert {{ background: #5a1d24; border: 1px solid #f85149; padding: 10px 14px; border-radius: 6px; margin-bottom: 16px; }}
</style>
</head>
<body>
  <h1>Bitcoin Fuzz Lab <span class="badge badge-neutral">v{_esc(version)}</span></h1>
  {err_banner}
  <div class="grid">
    <div class="card">
      <h2>Target &amp; Sync</h2>
      <p>Status: <span class="badge {_status_badge_class(overall_status)}">{_esc(overall_status)}</span></p>
      <p>Active Ref: <code>{_esc(ref_label)}</code></p>
      <p>Commit SHA: <code>{_esc(target_sha or 'pending')}</code></p>
      <p>C++ Tree Hash: <code>{_esc(tree_hash[:16] if tree_hash else 'pending')}</code></p>
      <p>Override: {ov_html}</p>
      <p class="muted">Last sync: {_esc(last_sync_at or 'never')}</p>
    </div>
    <div class="card">
      <h2>Co-Location &amp; Resources</h2>
      <p>Audit Worker: {aw_badge}</p>
      <p>System Telemetry: {telemetry_html}</p>
      <p>Active Job: <code>{_esc(aw_map.get('active_job_id') or 'none')}</code></p>
      <p>Queued Jobs: {int(aw_map.get('queued_jobs') or 0)}</p>
      <p>Tier A / B Targets: {int(tier_map.get('tier_a_targets') or 0)} / {int(tier_map.get('tier_b_targets') or 0)}</p>
      <p>Tier A / B Picks: {int(tier_map.get('tier_a_picks') or 0)} / {int(tier_map.get('tier_b_picks') or 0)} ({tier_a_pct:.1f}% Tier A)</p>
    </div>
    <div class="card">
      <h2>Part 2 LLM Author</h2>
      <p>Enabled: <strong>{'yes' if llm_enabled else 'no (Part 1 only)'}</strong></p>
      <p>Campaign Status: <span class="badge {_status_badge_class(str(camp_map.get('status') or 'idle'))}">{_esc(camp_map.get('status') or 'idle')}</span></p>
      <p>Subsystem: <code>{_esc(camp_map.get('subsystem') or '-')}</code></p>
      <p>Rounds: {int(camp_map.get('rounds_run') or 0)} / {int(camp_map.get('max_rounds') or 0)}</p>
      <p>Spend: ${spent_usd:.4f} / ${max_usd:.2f} | Best Cov: {best_cov:.2f}%</p>
    </div>
  </div>

  <div class="card" style="margin-bottom: 20px;">
    <h2>Engine Roster</h2>
    <table>
      <thead><tr><th>Engine</th><th>Status</th><th>Slots</th><th>Execs</th><th>Crashes</th><th>Last Target</th></tr></thead>
      <tbody>{''.join(engine_rows)}</tbody>
    </table>
  </div>

  <div class="card" style="margin-bottom: 20px;">
    <h2>Coverage Reports</h2>
    {cov_links_html}
  </div>

  <div class="card">
    <h2>Crashes ({crashes_count})</h2>
    {crashes_section_html}
  </div>
</body>
</html>
"""


__all__ = ["render_dashboard"]
