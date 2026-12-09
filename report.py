#!/usr/bin/env python3

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
import ollama

# all paths
BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "parsed/summary.jsonl"
OFFSET_FILE = BASE_DIR / "llm/honeypot_state.json"
AI_INSIGHTS_FILE = BASE_DIR / "parsed/ai_insights.json"
LLM_LOG_FILE = BASE_DIR / "logs/honeybot.log"
IGNORED_IPS = {"63.155.49.149", "127.0.0.1"}  # ignore your own IPs

# llm setup
MODEL = "honeybot"  # uses qwen with custom prompt and parameters
MAX_EVENTS = 6
LLM_TIMEOUT = 600
CLIENT = ollama.Client(host="http://localhost:11434", timeout=LLM_TIMEOUT)

# log setup
log = logging.getLogger(__name__)
log.setLevel(logging.DEBUG)
if not log.handlers:
    file_handler = logging.FileHandler(LLM_LOG_FILE)
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
    log.addHandler(file_handler)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
    log.addHandler(stream_handler)


# Handles open, read, and offset persistence for the JSONL event log
class LogReader:
    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.load_offset()

    def load_offset(self):
        if OFFSET_FILE.exists():
            try:
                self.offset = json.loads(OFFSET_FILE.read_text()).get("offset", 0)
            except Exception:
                self.offset = 0

    def save_offset(self):
        OFFSET_FILE.parent.mkdir(parents=True, exist_ok=True)
        OFFSET_FILE.write_text(json.dumps({"offset": self.offset}))

    def read_new(self):
        if not self.path.exists():
            return []

        events = []
        with open(self.path, "r", errors="ignore") as f:
            f.seek(self.offset)
            while len(events) < MAX_EVENTS:
                line = f.readline()
                if not line:
                    break
                try:
                    event = json.loads(line.strip())
                    if event.get("src_ip") not in IGNORED_IPS:
                        events.append(event)
                except json.JSONDecodeError:
                    pass
                self.offset = f.tell()

        return events


_PROMPT_TEMPLATE = """\
Analyze the following honeypot events and respond per your instructions. \
You must respond ONLY with a valid JSON object. No markdown, no headers, no commentary. \
All string values MUST use double quotes. If a string value contains double quotes, escape them as \\". \
Never use single quotes anywhere in the JSON. \
Start your response with {{ and end with }}.

Events:
{events_json}
"""


def extract_and_fix_json(raw: str):
    raw = re.sub(r"```json|```", "", raw).strip()

    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        log.warning("Initial JSON parse failed (%s), attempting repair...", e)

    match = re.search(r'"html_additions"\s*:\s*[\'"](.+?)[\'"](\s*[},])', raw, flags=re.DOTALL)
    if match:
        safe_value = json.dumps(match.group(1).strip("'"))
        raw = raw[:match.start()] + f'"html_additions": {safe_value}' + match.group(2) + raw[match.end():]

    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        log.error("Repair failed: %s", e)
        raise


def query_llm(events: list[dict]):
    prompt = _PROMPT_TEMPLATE.format(events_json=json.dumps(events, indent=2))
    try:
        resp = CLIENT.generate(model=MODEL, prompt=prompt)
        raw = resp.response
        log.info("LLM raw output:\n%s", raw)
        return extract_and_fix_json(raw)
    except ollama.ResponseError as exc:
        log.error("LLM request failed: %s", exc)
    return None


def main():
    reader = LogReader(LOG_FILE)
    start_offset = reader.offset
    events = reader.read_new()

    if not events:
        log.info("No new events for LLM.")
        return

    log.info("Analysing %d event(s)...", len(events))
    analysis = query_llm(events)
    if not analysis:
        log.warning("LLM returned nothing — insights not updated.")
        reader.offset = start_offset
        return

    analysis["generated_at"] = datetime.now(timezone.utc).isoformat()
    analysis["model"] = MODEL

    tmp = AI_INSIGHTS_FILE.with_suffix(".tmp")
    try:
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(AI_INSIGHTS_FILE)
    except Exception:
        tmp.unlink(missing_ok=True)
        reader.offset = start_offset
        raise

    reader.save_offset()
    log.info("Saved AI insights to %s", AI_INSIGHTS_FILE)

    # rebuild site/archive.html right away with the fresh AI summary
    import dashboard
    dashboard.build()


if __name__ == "__main__":
    main()
