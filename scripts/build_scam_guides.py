"""
Regenerates the scam guides' example results (app/scam_guide_results.json)
with the real checks. Run it after changing a guide's example or what
PreClear checks for:

    python -m scripts.build_scam_guides

Reputation lookups are turned off, so it never contacts VirusTotal and
always gives the same results. The test suite fails if the stored results
fall out of date.
"""
import os

os.environ["VIRUSTOTAL_API_KEY"] = ""  # before the app reads its settings

from app import scam_guides  # noqa: E402


def main() -> None:
    scam_guides.write()
    for slug, result in scam_guides.load().items():
        print(f"{slug}: {result['label']} ({len(result['signs'])} warning signs)")


if __name__ == "__main__":
    main()
