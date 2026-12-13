"""
Regenerates the public demo page's results (app/demo_results.json) with the
real checks. Run it after changing what PreClear checks for:

    python -m scripts.build_demo

Reputation lookups are turned off, so it never contacts VirusTotal and
always gives the same results. The test suite fails if the stored results
fall out of date.
"""
import os

os.environ["VIRUSTOTAL_API_KEY"] = ""  # before the app reads its settings

from app import demo  # noqa: E402


def main() -> None:
    demo.write()
    for example in demo.load():
        result = example["result"]
        print(f"{example['key']}: {result['label']} ({len(result['signs'])} warning signs)")


if __name__ == "__main__":
    main()
