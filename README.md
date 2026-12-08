# SBOM Blind Spot Scanner

## What it is

SBOM Blind Spot Scanner gives visibility into the components that make up a piece of software a business is considering bringing in-house. A user supplies an existing CycloneDX SBOM — from Syft or any other tool that can produce one — and the pipeline checks each component for known vulnerabilities using Grype, while independently judging whether every component in that inventory could actually be identified and checked in the first place. The two results are joined into a single report that shows not just what was found, but where the picture is incomplete — turning a long list of parts into a clear picture of what's covered and what isn't.

## Who it's for

Anyone evaluating a piece of third-party or open-source software before bringing it into their business — an IT or security reviewer, or someone responsible for approving new software before it's brought in — who wants to know where known vulnerabilities sit and where visibility runs out before committing to that software. The reporting is written in plain language, so the result is useful to the person making the decision, not only to someone already fluent in security tooling.

## Where it's heading

The core tool works today: a local web page where you upload your own CycloneDX SBOM and get a full report back, verified end-to-end on real hardware. The next planned improvement is letting you download the report you generate, so a result can be saved and shared rather than only viewed. The larger goal is removing the one requirement that remains — that you already have an SBOM in hand: a future version would let you name a piece of software directly (a source repository or a container image) and generate the SBOM for you with Syft, before running everything described here.

## Try it

Quick start:

1. Install [Grype](https://github.com/anchore/grype) and make sure it's on your PATH.
2. Refresh its vulnerability database once: `grype db update`
3. Start the server: `python server.py`
4. Open **http://127.0.0.1:8000** in your browser — **this address only works while the server from step 3 is running.**
5. Upload a CycloneDX JSON SBOM. The page runs the full pipeline (Grype → coverage → combine) and shows the result as a dashboard.

Nothing you upload is kept — each upload runs in its own temporary folder, deleted once the result is shown. Scans use whatever database is already on the machine and don't download one mid-scan, so a scan stays fast and the database's date is recorded in the report. No dependencies beyond Python's standard library and Grype.

## Run it from the command line

```
python run_pipeline.py --sbom path/to/sbom.json --outdir pipeline-out
python build_dashboard.py --outdir pipeline-out --title "My software" --out dashboard.html
```

## Tests

Automated tests cover input validation, component classification, the purl
join, the full pipeline, and dashboard generation:

```
python -m unittest test_pipeline -v
```

They use only the standard library and do not require Grype — they feed the
pipeline a known Grype result, so the suite runs in a second or two anywhere
Python does. A live Grype scan on real software is the one check done by hand.

## How it works

1. **Grype** scans the SBOM against its vulnerability database.
2. **`sbom_coverage.py`** independently classifies every component in the SBOM by whether it could even be identified well enough to look up — this step queries no database. Its categories:
   - **Lookup-ready** — identified clearly enough to attempt a lookup.
   - **Insufficient data** — the SBOM itself is missing something (no scanner could judge this one).
   - **Outside v0 scope** — outside this prototype's purl-based rules (an OS package, for example). This does *not* mean unchecked — Grype may have covered it anyway.
   - **Excluded** — not a software package (a dependency lock file, an OS entry).
3. **`combine.py`** joins the two by exact package URL into one report, and counts anything that didn't link — the gap between "Grype found something" and "we could tie it to a component."
4. **`build_dashboard.py`** renders that report as a standalone dashboard, with a panel that distinguishes genuine blind spots from components merely outside this tool's current rules.

## What this doesn't claim to be

This is an educational visibility and reporting aid, not a security assessment or certification. Specifically:

- **It starts from an SBOM; it doesn't make one.** You need a CycloneDX SBOM in hand first — the tool doesn't fetch or inspect the software itself.
- **"Lookup-ready" is not "safe."** It means a component could be looked up, not that it was found clean.
- **No linked match is not proof of safety.** Findings are joined to components by exact package URL, so a formatting difference could hide a real match.
- **"Outside scope" is not "unchecked."** A component outside this prototype's rules may still have been scanned by Grype — the report shows when that happened.
- **It's one snapshot.** One tool version, one vulnerability-database date, one copy of the source. Re-running with a newer database can change the result.

## Repository layout

- `run_pipeline.py` — runs Grype, coverage, and combine from one command.
- `sbom_coverage.py` — classifies components by whether they can be checked.
- `combine.py` — joins coverage results with Grype's findings by purl.
- `build_dashboard.py` — generates the dashboard from a pipeline run.
- `server.py` — local web page for uploading an SBOM and getting the dashboard back.
- `sbom-dashboard.html` — the OpenEMR / illustrative-example dashboard built so far.
- `sboms/` — example SBOMs and scan results, including the tests used to verify the pipeline (SBOM-input vs. directory-input comparison, scoped-npm and Composer ecosystem checks).
