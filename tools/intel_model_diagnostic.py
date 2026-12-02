"""Report fixed diagnostic categories without publishing model or server logs."""

from pathlib import Path
import re
import sys

TAIL_BYTES = 32768
SIGNALS = (
    ("memory allocation failure reported", r"out of memory|cannot allocate memory|failed to allocate|not enough memory|requires more system memory|oom[- _]kill"),
    ("model load or runner failure reported", r"(?:failed|unable) to load model|error loading model|runner process (?:has )?terminated|runner (?:crashed|exited)"),
    ("model format or request rejected", r"unsupported (?:model|architecture|quantization)|unknown model architecture|unsupported.*reasoning|(?:status|http)[ :]+(?:400|404|422)\b|model unavailable"),
    ("local connection failure reported", r"connection refused|connection reset|connect error"),
)


def read_tail(path):
    try:
        with path.open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(stream.tell() - TAIL_BYTES, 0))
            return stream.read(TAIL_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def diagnostic(status, budget, elapsed, logs):
    if status == 124:
        cause = f"timed out after a {budget}-second budget"
    elif status == 137:
        cause = "was killed; timeout escalation or a runner kill is possible"
    else:
        cause = "exited before completing inference"
    signals = [label for label, pattern in SIGNALS if re.search(pattern, logs, re.IGNORECASE)]
    signal_text = "; ".join(signals) or "no recognized diagnostic signal"
    return f"OpenCode {cause} (exit {status}, {elapsed}s elapsed). Logs: {signal_text}."


if __name__ == "__main__":
    status, budget, elapsed = map(int, sys.argv[1:4])
    logs = "\n".join(read_tail(Path(name)) for name in sys.argv[4:])
    print("::warning::" + diagnostic(status, budget, elapsed, logs))
