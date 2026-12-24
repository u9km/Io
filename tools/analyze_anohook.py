#!/usr/bin/env python3
"""
analyze_anohook.py — Fast Forensics Analyzer for anohook_*.jsonl (log_overlay.mm v25)
Zero external dependencies (Python 3.8+).

Usage:
  python3 analyze_anohook.py anohook_1740000000.jsonl
  python3 analyze_anohook.py anohook_*.jsonl --mem-spike 15 --stall-ms 200 --context 8 --out report.md
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


# --- أنماط الكشف المطابقة لوسوم log_overlay.mm v25 و crash_diagnostics.mm v25 ---

RE_CRASH = re.compile(
    r"(\[CRASH-DIAG|\[L2-|\[SBXK:|\[DIAG:|EXC_[A-Z_]+|SIG(SEGV|BUS|ABRT|ILL|TRAP|KILL|SYS)|"
    r"Mach\s*exception|watchdog|Jetsam|unrecognized selector|NSException|stack\s*overflow|abort\(\)|fatal)",
    re.IGNORECASE,
)

RE_SDK = re.compile(
    r"(\[SDK-ANALYSIS|SDK\[|\[CS:|\[CS/UQM\]|[CrashSight]|CrashSight|AnoSDK|TssSDK|GCloud|"
    r"\[MACHO-|\[DYLD-LIVE|dlopen|dlsym|MSHook|DobbyHook|fishhook)",
    re.IGNORECASE,
)

RE_MEM_TAG = re.compile(
    r"([L1-MEM]|\[SNAPSHOT|[THREADS]|━━\s*MARK\s*#|Jetsam|phys_footprint|memory\s*warning)",
    re.IGNORECASE,
)

# استخراج قيم الذاكرة بالـ MB من نصوص MARK / THREADS / L1-MEM / SNAPSHOT
RE_MEM_MB = re.compile(
    r"(?:MEM|mem|phys_footprint|rss|footprint)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*MB",
    re.IGNORECASE,
)
RE_AVAIL_MB = re.compile(
    r"(?:avail|av|available)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(?:MB)?",
    re.IGNORECASE,
)
RE_DELTA_MB = re.compile(
    r"(?:Δ|delta|dMem)\s*([+-]\d+(?:\.\d+)?)\s*MB",
    re.IGNORECASE,
)
RE_FPS = re.compile(r"(\d+(?:\.\d+)?)\s*fps", re.IGNORECASE)


@dataclass
class Record:
    idx: int
    seq: int
    ts: str
    t: float
    dt_ms: float
    lvl: str
    repeat: int
    marker: bool
    thr: str
    loc: str
    msg: str

    def short_line(self, max_msg: int = 180) -> str:
        rep = f" [x{self.repeat}]" if self.repeat > 1 else ""
        loc = f" <{self.loc}>" if self.loc else ""
        body = self.msg.replace("\n", " ↵ ")
        if len(body) > max_msg:
            body = body[: max_msg - 1] + "…"
        tag = "MRK" if self.marker else self.lvl
        return f"#{self.seq:04d} {self.ts} +{self.t:6.2f}s Δ{self.dt_ms:6.1f}ms [{self.thr}] [{tag}]{rep}{loc} {body}"


@dataclass
class MemSample:
    record: Record
    mem_mb: Optional[float]
    avail_mb: Optional[float]
    reported_delta_mb: Optional[float]
    computed_delta_mb: Optional[float] = None
    fps: Optional[float] = None


@dataclass
class AnalysisResult:
    filepath: str
    session: Dict[str, Any] = field(default_factory=dict)
    total_lines: int = 0
    bad_lines: int = 0
    records: List[Record] = field(default_factory=list)
    level_counts: Counter = field(default_factory=Counter)
    thread_counts: Counter = field(default_factory=Counter)
    total_repeats_coalesced: int = 0

    sdk_events: List[Record] = field(default_factory=list)
    crash_events: List[Record] = field(default_factory=list)
    mem_samples: List[MemSample] = field(default_factory=list)
    mem_spikes: List[Tuple[MemSample, str]] = field(default_factory=list)
    stalls: List[Record] = field(default_factory=list)
    markers: List[Record] = field(default_factory=list)
    bursts: List[Record] = field(default_factory=list)


def parse_jsonl(
    filepath: str,
    mem_spike_mb: float,
    low_avail_mb: float,
    stall_ms: float,
    burst_min: int,
) -> AnalysisResult:
    res = AnalysisResult(filepath=filepath)
    prev_mem_mb: Optional[float] = None

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            res.total_lines += 1
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                res.bad_lines += 1
                continue

            if not isinstance(obj, dict):
                res.bad_lines += 1
                continue

            if obj.get("type") == "session":
                res.session = obj
                if isinstance(obj.get("mem_mb"), (int, float)) and obj["mem_mb"] > 0:
                    prev_mem_mb = float(obj["mem_mb"])
                continue

            rec = Record(
                idx=len(res.records),
                seq=int(obj.get("seq", 0)),
                ts=str(obj.get("ts", "")),
                t=float(obj.get("t", 0.0)),
                dt_ms=float(obj.get("dt_ms", 0.0)),
                lvl=str(obj.get("lvl", "INF")),
                repeat=max(1, int(obj.get("repeat", 1))),
                marker=bool(obj.get("marker", False)),
                thr=str(obj.get("thr", "")),
                loc=str(obj.get("loc", "")),
                msg=str(obj.get("msg", "")),
            )
            res.records.append(rec)

            res.level_counts[rec.lvl] += 1
            res.thread_counts[rec.thr] += 1
            if rec.repeat > 1:
                res.total_repeats_coalesced += rec.repeat - 1
            if rec.repeat >= burst_min:
                res.bursts.append(rec)
            if rec.marker:
                res.markers.append(rec)

            # 1) تسلسل نداءات SDK / Hooks / Mach-O
            if rec.lvl == "HOK" or RE_SDK.search(rec.msg) or RE_SDK.search(rec.loc):
                res.sdk_events.append(rec)

            # 2) مؤشرات ومسببات الكراش
            if rec.lvl == "ERR" or RE_CRASH.search(rec.msg):
                res.crash_events.append(rec)

            # 3) توقفات التنفيذ (Stalls)
            if rec.seq > 1 and rec.dt_ms >= stall_ms:
                res.stalls.append(rec)

            # 4) قياسات وطفرات الذاكرة
            if rec.marker or RE_MEM_TAG.search(rec.msg) or RE_MEM_MB.search(rec.msg):
                m_mem = RE_MEM_MB.search(rec.msg)
                m_av = RE_AVAIL_MB.search(rec.msg)
                m_dl = RE_DELTA_MB.search(rec.msg)
                m_fps = RE_FPS.search(rec.msg)

                mem_val = float(m_mem.group(1)) if m_mem else None
                av_val = float(m_av.group(1)) if m_av else None
                rep_delta = float(m_dl.group(1)) if m_dl else None
                fps_val = float(m_fps.group(1)) if m_fps else None

                if mem_val is not None or av_val is not None or "jetsam" in rec.msg.lower():
                    sample = MemSample(
                        record=rec,
                        mem_mb=mem_val,
                        avail_mb=av_val,
                        reported_delta_mb=rep_delta,
                        fps=fps_val,
                    )
                    reasons: List[str] = []

                    if mem_val is not None:
                        if prev_mem_mb is not None:
                            diff = mem_val - prev_mem_mb
                            sample.computed_delta_mb = diff
                            if diff >= mem_spike_mb:
                                reasons.append(f"JUMP +{diff:.1f}MB (from {prev_mem_mb:.1f}MB)")
                        prev_mem_mb = mem_val

                    if rep_delta is not None and rep_delta >= mem_spike_mb and not reasons:
                        reasons.append(f"MARK_JUMP +{rep_delta:.1f}MB")

                    if av_val is not None and 0 <= av_val <= low_avail_mb:
                        reasons.append(f"LOW_AVAIL {av_val:.1f}MB (Jetsam risk)")

                    if "jetsam" in rec.msg.lower() or "memory warning" in rec.msg.lower():
                        reasons.append("MEM_PRESSURE_EVENT")

                    res.mem_samples.append(sample)
                    if reasons:
                        res.mem_spikes.append((sample, " | ".join(reasons)))

    return res


def extract_sdk_signature(rec: Record) -> str:
    """تبسيط سطر SDK لاستخراج ملخص التسلسل بدون تشويش العناوين."""
    first_line = rec.msg.splitlines()[0].strip() if rec.msg else ""
    if rec.loc:
        return f"[{rec.lvl}] <{rec.loc}> {first_line[:90]}"
    return f"[{rec.lvl}] {first_line[:110]}"


def build_report(
    res: AnalysisResult,
    context_radius: int,
    max_sdk: int,
    max_crashes: int,
) -> str:
    out: List[str] = []
    add = out.append

    add(f"# AnoHook Forensics Report — `{os.path.basename(res.filepath)}`")
    add("")

    # --- 1) ملخص الجلسة ---
    s = res.session
    duration = (res.records[-1].t - res.records[0].t) if len(res.records) >= 2 else 0.0
    add("## 1. Session Overview")
    if s:
        add(
            f"- **Device / OS:** `{s.get('device', '?')}` | `{s.get('os', '?')}` | "
            f"**PID:** `{s.get('pid', '?')}` | **HUD:** `{s.get('hud', '?')}`"
        )
        add(
            f"- **Export-time Snapshot:** Memory `{s.get('mem_mb', '?')} MB` | "
            f"Avail `{s.get('avail_mb', '?')} MB` | Threads `{s.get('threads', '?')}`"
        )
    add(
        f"- **Records Parsed:** `{len(res.records)}` (bad lines: `{res.bad_lines}`, "
        f"coalesced duplicates saved: `{res.total_repeats_coalesced}`)"
    )
    add(f"- **Captured Duration:** `{duration:.2f}s`")
    lvl_summary = ", ".join(f"{k}:{v}" for k, v in res.level_counts.most_common())
    add(f"- **Levels:** {lvl_summary or 'none'}")
    top_thr = ", ".join(f"`{k}` ({v})" for k, v in res.thread_counts.most_common(6))
    add(f"- **Top Active Threads:** {top_thr or 'none'}")
    add("")

    # --- 2) مسببات الكراش والسياق المحيط ---
    add(f"## 2. Crash & Critical Diagnostics ({len(res.crash_events)} hits)")
    if not res.crash_events:
        add("_No explicit crash signatures or ERR records detected._")
    else:
        for rec in res.crash_events[:max_crashes]:
            add(f"- `{rec.short_line(220)}`")
        if len(res.crash_events) > max_crashes:
            add(f"- _... (+{len(res.crash_events) - max_crashes} more crash/ERR records)_")

        # نافذة السياق حول أول مؤشر كراش حرج وآخر مؤشر كراش
        anchors = [res.crash_events[0]]
        if len(res.crash_events) > 1 and (res.crash_events[-1].idx - res.crash_events[0].idx) > context_radius:
            anchors.append(res.crash_events[-1])

        for label, anchor in zip(["First Critical Event", "Last Critical Event"], anchors):
            add("")
            add(f"### Context ±{context_radius} around {label} (`#{anchor.seq}`)")
            add("```text")
            start = max(0, anchor.idx - context_radius)
            end = min(len(res.records), anchor.idx + context_radius + 1)
            for i in range(start, end):
                prefix = ">>> " if i == anchor.idx else "    "
                add(prefix + res.records[i].short_line(200))
            add("```")
    add("")

    # --- 3) تسلسل نداءات SDK / Hooks ---
    add(f"## 3. SDK & Hook Call Sequence ({len(res.sdk_events)} events)")
    if not res.sdk_events:
        add("_No SDK / Hook events matched._")
    else:
        # تسلسل مضغوط (يطوي النداءات المتتالية المتطابقة)
        collapsed: List[Tuple[Record, int]] = []
        for rec in res.sdk_events:
            sig = extract_sdk_signature(rec)
            if collapsed and extract_sdk_signature(collapsed[-1][0]) == sig:
                collapsed[-1] = (collapsed[-1][0], collapsed[-1][1] + rec.repeat)
            else:
                collapsed.append((rec, rec.repeat))

        add(f"- **Condensed Transitions:** `{len(collapsed)}` distinct stages")
        add("```text")
        for step_no, (rec, total_hits) in enumerate(collapsed[:max_sdk], 1):
            mult = f" (total x{total_hits})" if total_hits > 1 else ""
            add(f"{step_no:03d}. +{rec.t:6.2f}s [{rec.thr}] {extract_sdk_signature(rec)}{mult}")
        if len(collapsed) > max_sdk:
            add(f"... (+{len(collapsed) - max_sdk} more SDK transitions; raise --max-sdk to view all)")
        add("```")
    add("")

    # --- 4) مسار الذاكرة وطفراتها ---
    add(f"## 4. Memory Trajectory & Spikes ({len(res.mem_samples)} samples, {len(res.mem_spikes)} spikes)")
    if not res.mem_samples:
        add("_No memory samples found (use MARK, SNAP, or THRD in HUD DIAG drawer to record samples)._")
    else:
        mems = [s.mem_mb for s in res.mem_samples if s.mem_mb is not None]
        avails = [s.avail_mb for s in res.mem_samples if s.avail_mb is not None and s.avail_mb >= 0]
        if mems:
            add(
                f"- **Footprint Range:** min `{min(mems):.1f} MB` → max `{max(mems):.1f} MB` "
                f"(net `{mems[-1] - mems[0]:+.1f} MB`)"
            )
        if avails:
            add(f"- **Lowest Available Memory:** `{min(avails):.1f} MB`")

        if res.mem_spikes:
            add("")
            add("### Detected Memory Spikes / Jetsam Risks")
            for sample, reason in res.mem_spikes:
                r = sample.record
                add(f"- **[{reason}]** `{r.short_line(180)}`")

        add("")
        add("### Memory Timeline")
        add("| Seq | Time (+s) | Footprint (MB) | Δ (MB) | Avail (MB) | FPS | Source |")
        add("|---:|---:|---:|---:|---:|---:|---|")
        for smp in res.mem_samples[:40]:
            r = smp.record
            mem_s = f"{smp.mem_mb:.1f}" if smp.mem_mb is not None else "-"
            d_val = smp.computed_delta_mb if smp.computed_delta_mb is not None else smp.reported_delta_mb
            del_s = f"{d_val:+.1f}" if d_val is not None else "-"
            av_s = f"{smp.avail_mb:.1f}" if smp.avail_mb is not None else "-"
            fps_s = f"{smp.fps:.0f}" if smp.fps is not None else "-"
            src = r.msg.splitlines()[0][:55].replace("|", "\\|")
            add(f"| #{r.seq} | +{r.t:.2f} | {mem_s} | {del_s} | {av_s} | {fps_s} | `{src}` |")
        if len(res.mem_samples) > 40:
            add(f"_... (+{len(res.mem_samples) - 40} more samples)_")
    add("")

    # --- 5) توقفات التنفيذ والانفجارات التكرارية ---
    add(f"## 5. Execution Stalls & Log Bursts")
    if res.stalls:
        top_stalls = sorted(res.stalls, key=lambda r: r.dt_ms, reverse=True)[:12]
        add(f"### Top Stalls (total `{len(res.stalls)}`)")
        for r in top_stalls:
            add(f"- **Δ{r.dt_ms:.1f}ms** `{r.short_line(160)}`")
    else:
        add("- _No execution stalls above threshold._")

    if res.bursts:
        top_bursts = sorted(res.bursts, key=lambda r: r.repeat, reverse=True)[:10]
        add("")
        add(f"### Top Repeated Bursts (coalesced `×N`)")
        for r in top_bursts:
            add(f"- **×{r.repeat}** `{r.short_line(160)}`")

    return "\n".join(out) + "\n"


def to_json_summary(res: AnalysisResult) -> Dict[str, Any]:
    mems = [s.mem_mb for s in res.mem_samples if s.mem_mb is not None]
    avails = [s.avail_mb for s in res.mem_samples if s.avail_mb is not None and s.avail_mb >= 0]
    return {
        "file": res.filepath,
        "session": res.session,
        "records": len(res.records),
        "bad_lines": res.bad_lines,
        "coalesced_repeats": res.total_repeats_coalesced,
        "levels": dict(res.level_counts),
        "top_threads": res.thread_counts.most_common(10),
        "crash_events": [
            {"seq": r.seq, "t": r.t, "thr": r.thr, "lvl": r.lvl, "msg": r.msg}
            for r in res.crash_events
        ],
        "sdk_sequence": [
            {"seq": r.seq, "t": r.t, "dt_ms": r.dt_ms, "thr": r.thr, "lvl": r.lvl, "repeat": r.repeat, "loc": r.loc, "msg": r.msg}
            for r in res.sdk_events
        ],
        "memory": {
            "min_mb": min(mems) if mems else None,
            "max_mb": max(mems) if mems else None,
            "min_avail_mb": min(avails) if avails else None,
            "spikes": [
                {
                    "seq": smp.record.seq,
                    "t": smp.record.t,
                    "mem_mb": smp.mem_mb,
                    "delta_mb": smp.computed_delta_mb or smp.reported_delta_mb,
                    "avail_mb": smp.avail_mb,
                    "reason": reason,
                    "msg": smp.record.msg,
                }
                for smp, reason in res.mem_spikes
            ],
        },
        "stalls": [
            {"seq": r.seq, "t": r.t, "dt_ms": r.dt_ms, "thr": r.thr, "msg": r.msg}
            for r in sorted(res.stalls, key=lambda x: x.dt_ms, reverse=True)[:25]
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Analyze anohook_*.jsonl exports from log_overlay.mm v25."
    )
    ap.add_argument("files", nargs="+", help="Path(s) or glob pattern(s) to anohook_*.jsonl")
    ap.add_argument("--mem-spike", type=float, default=20.0, help="Memory jump threshold in MB (default: 20)")
    ap.add_argument("--low-avail", type=float, default=150.0, help="Jetsam low available memory threshold in MB (default: 150)")
    ap.add_argument("--stall-ms", type=float, default=250.0, help="Execution gap/stall threshold in ms (default: 250)")
    ap.add_argument("--burst-min", type=int, default=5, help="Minimum repeat count to report as burst (default: 5)")
    ap.add_argument("--context", type=int, default=6, help="Context lines before/after critical crash events (default: 6)")
    ap.add_argument("--max-sdk", type=int, default=80, help="Max SDK transitions to print (default: 80)")
    ap.add_argument("--max-crashes", type=int, default=30, help="Max crash/ERR entries to print (default: 30)")
    ap.add_argument("--out", help="Write Markdown report to file instead of stdout")
    ap.add_argument("--json-out", help="Also export structured machine-readable JSON summary")
    args = ap.parse_args()

    expanded_files: List[str] = []
    for pattern in args.files:
        matches = sorted(glob.glob(pattern))
        expanded_files.extend(matches if matches else [pattern])

    reports: List[str] = []
    json_summaries: List[Dict[str, Any]] = []

    for path in expanded_files:
        if not os.path.isfile(path):
            print(f"[!] File not found: {path}", file=sys.stderr)
            continue
        res = parse_jsonl(
            filepath=path,
            mem_spike_mb=args.mem_spike,
            low_avail_mb=args.low_avail,
            stall_ms=args.stall_ms,
            burst_min=args.burst_min,
        )
        reports.append(build_report(res, args.context, args.max_sdk, args.max_crashes))
        if args.json_out:
            json_summaries.append(to_json_summary(res))

    if not reports:
        return 1

    final_md = "\n---\n\n".join(reports)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(final_md)
        print(f"[+] Report written to {args.out}")
    else:
        sys.stdout.write(final_md)

    if args.json_out:
        payload: Any = json_summaries[0] if len(json_summaries) == 1 else json_summaries
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"[+] JSON summary written to {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
