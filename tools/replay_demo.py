import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen


API_URL = "http://localhost:8000/api/alerts"
SAMPLE_PATH = Path(__file__).resolve().parents[1] / "samples" / "brute-force-lateral-movement.json"


def main() -> int:
    alerts = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    started_at = datetime.now(timezone.utc)
    for index, alert in enumerate(alerts):
        alert["timestamp"] = (started_at + timedelta(seconds=index * 20)).isoformat()
        request = Request(
            API_URL,
            data=json.dumps(alert).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=10) as response:
                print(response.read().decode("utf-8"))
        except (URLError, TimeoutError) as error:
            print(f"Replay failed: {error}", file=sys.stderr)
            return 1
        if index < len(alerts) - 1:
            time.sleep(1)
    print("Replay complete. Refresh the analyst queue to view the incident.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
