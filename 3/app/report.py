import json
import math
import uuid
from collections import Counter
from datetime import datetime

KINDS = ("FILE_CREATE FILE_OPEN_CREATE FILE_MODIFY FILE_DELETE FILE_RENAME "
         "NET_CONNECT NET_ACCEPT NET_SEND NET_RECV").split()


def date_text(t):
    return datetime.fromtimestamp(t).astimezone().isoformat(timespec="seconds")


class ReportGenerator:
    def __init__(self, config, logger):
        self.config, self.logger = config, logger

    def generate(self, sid, start, end):
        start = max(start, end - self.config.period)
        names, owners, exits, memory, cpu = {}, {}, {}, {}, {}
        counts, launches, traffic, unknown = Counter(), Counter(), Counter(), Counter()
        traces, active = [], {}
        peak_cpu = None
        with self.logger.snapshot("events", "metrics") as (rows, losses):
            partial = any(s == sid and lo <= end and hi >= start
                          for s, lo, hi, _ in map(json.loads, losses))
            for source in ("events", "metrics"):
                for row in rows(source):
                    t = float(row["timestamp"])
                    if row["session_id"] != sid or t > end or not row["pid"]:
                        continue
                    key = int(row["pid"]), float(row["process_create_time"])
                    kind = row.get("event")
                    if kind == "TRACE_START":
                        active[key] = t
                    elif kind == "TRACE_STOP":
                        begin = active.pop(key, None)
                        if t >= start:
                            traces.append(f"{row['command']} PID {key[0]}: "
                                          f"{date_text(max(start, begin)) if begin is not None else 'unknown'} — {date_text(t)}")
                    if t < start:
                        continue
                    names[key], owners[key] = row["command"], int(row["uid"])
                    if kind:
                        counts[kind] += 1
                        if kind == "PROCESS_START":
                            launches[names[key]] += 1
                        if kind == "PROCESS_EXIT":
                            exits[key] = t
                        if kind in ("NET_SEND", "NET_RECV"):
                            details = json.loads(row["details"])
                            if "bytes" in details:
                                traffic[kind] += details["bytes"]
                            else:
                                unknown[kind] += 1
                    else:
                        rss = int(row["memory_bytes"]) / 1024**2
                        memory[key] = max(memory.get(key, 0), rss)
                        try:
                            value = float(row["cpu_percent"])
                        except ValueError:
                            continue
                        if math.isfinite(value) and value >= 0:
                            total, n = cpu.get(key, (0, 0))
                            cpu[key] = total + value, n + 1
                            peak_cpu = value if peak_cpu is None else max(peak_cpu, value)
        traces.extend(f"PID {key[0]}: {date_text(max(start, t))} — active at period end"
                      for key, t in active.items())
        duration = {k: max(0, exits.get(k, end) - max(k[1], start)) for k in names}
        root = sum(v == 0 for v in owners.values())
        summary = [
            f"Period: {date_text(start)} — {date_text(end)} ({end-start:.2f} seconds)",
            f"Process instances: {len(names)}; unique commands: {len(set(names.values()))}",
            f"Starts: {counts['PROCESS_START']}; exits: {counts['PROCESS_EXIT']}",
            f"UID 0: {root}; nonzero UID: {len(names)-root}",
            "Most frequent starts: " + (", ".join(f"{n} ({c})" for n, c in launches.most_common(self.config.top)) or "none"),
            "Peak RSS (MiB): " + (f"{max(memory.values()):.2f}" if memory else "unavailable"),
            "Peak CPU (%): " + (str(peak_cpu) if peak_cpu is not None else "unavailable"),
            "File and network statistics cover traced processes only.",
            *(f"{k}: {counts[k]}" for k in KINDS),
            *(f"{k} known bytes: {traffic[k]}; operations with unknown length: {unknown[k]}"
              for k in ("NET_SEND", "NET_RECV")),
            "Traces: " + ("\n".join(traces) or "none recorded"),
        ]
        if partial:
            summary.insert(0, "Incomplete data: log rotation removed records in this period.")
        folder = self.config.reports / uuid.uuid4().hex
        folder.mkdir(mode=0o700, parents=True)
        from matplotlib import use
        use("Agg")
        from matplotlib.figure import Figure
        images = []
        for name, values, unit in [
            ("memory", memory, "Maximum RSS (MiB)"),
            ("cpu", {k: s/n for k, (s, n) in cpu.items()}, "Mean CPU (%)"),
            ("duration", duration, "Observed lifetime overlap (seconds)"),
        ]:
            limit = self.config.duration_max_processes if name == "duration" else self.config.top
            ranked = sorted(values, key=values.get, reverse=True)[:limit or None]
            if name == "duration" and len(ranked) > 80:
                from .duration_image import write_duration
                image = folder / "duration.png"
                write_duration(image, ranked, values, names, unit)
                images.append(image)
                continue
            ranked.reverse()
            fig = Figure(figsize=(8, max(3, len(ranked)*0.4+1.5)), layout="constrained")
            ax = fig.subplots()
            ax.barh(range(len(ranked)), [values[k] for k in ranked])
            ax.set_yticks(range(len(ranked)), [f"{names[k]} ({k[0]})" for k in ranked])
            ax.set_xlabel(unit)
            if not ranked:
                ax.set_title("No measurements available")
            image = folder / (name + ".png")
            fig.savefig(image)
            images.append(image)
        text = "\n".join(summary)
        (folder / "summary.txt").write_text(text, encoding="utf8")
        return text, images
