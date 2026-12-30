# GrayZone

Research materials for *The Gray Zone: An LLM-Assisted Empirical Study of Sensitive API Usage Intent in Benign and Malicious Android Apps*.

## Quick start

Use Python 3.10 or later. Install the dependencies from the repository root.

    python -m pip install -r requirements.txt

### Analyze your own APKs

    python run.py --apk-dir path/to/apks

GrayZone scans subdirectories, deduplicates APKs by SHA-256, clusters sensitive operations, and deterministically samples up to ten calls per app.

Each input contains two layers of code context. The core holds up to 16 methods and 48,000 characters. Supplementary context extends the combined limits to 300 methods and 500,000 characters. GrayZone always retains the complete target method, even when it exceeds either character limit. These limits apply to method bodies and their metadata. The prompt, manifest, and list of omitted methods are counted separately from the code budget.

Review the inputs in `local/run/job/inputs/`. Set `OPENAI_API_KEY` locally and use `OPENAI_MODEL` to select a model that supports medium reasoning effort.

    python run.py --apk-dir path/to/apks --run

The `--run` option sends each sampled call and its code context to the OpenAI Responses API for labeling and up to one follow-up review. API charges apply. Use `--limit 1` to try one pending case. Repeat the command to resume labeling, or use `--output` to start a new run in a separate directory.

### Compare matched apps (optional)

Add `--metadata records.csv` to either scan command. The CSV header is

    sha256,vt_detection,market

Use the APK's SHA-256 digest, its VirusTotal detection count, and its source market. Set `market` to `Google Play` for verified Google Play records.

GrayZone reads package names and signing certificates from the APKs. It groups apps that share a package name or any signing certificate, including indirect links. Each group contributes at most one app to the matched sample. Apps with missing package names or unavailable certificates remain in the scan results and are excluded from matching.

GrayZone pairs an app with zero VirusTotal detections with one having at least ten. Both apps must have at least five eligible operations and the same target API level (31 or higher). The larger APK can be up to 1.25 times the size of the smaller one.

## Analysis outputs

The default output directory is `local/run/`.

| File | Contents |
|---|---|
| `apps.csv` | Package names, certificate SHA-256 fingerprints (semicolon-separated), extraction status, group IDs, app metadata, sample counts, and gray shares for fully labeled samples. |
| `inventory.csv` | Sensitive API counts and densities by category. |
| `production.sqlite` | Call sites, cluster assignments, and representatives. |
| `calls.csv` | Sampled calls and their labels. |
| `context.csv` | Core and total method and character counts, omitted method counts, and target overflows. |
| `intent_features.csv` | Share of each category and intent combination among all sampled calls in an app. |
| `pairs.csv` | Matched apps and paired differences in gray share. |
| `summary.json` | Corpus totals and the mean paired difference in percentage points (high minus zero detections). |
| `failures.csv` | APKs that failed to scan and the associated errors. |
| `job/results/progress.json` | Labeling progress, token usage, and estimated cost. |

## Contents

| Directory | Contents |
|---|---|
| [configs/](configs/) | Sensitive API categories and matching rules. |
| [datasets/](datasets/) | Pseudonymized app records, matched pairs, sampled calls, human and model labels, and token counts. |
| [datasets/clusters/](datasets/clusters/) | Cluster representatives and call-site assignments. |
| [datasets/detector/](datasets/detector/) | Detection features, data splits, and predictions. |
| [examples/](examples/) | A synthetic example of the model input format. |
| [prompts/](prompts/) | The base prompt and its paraphrased version. |
| [results/](results/) | API usage statistics by app group and target API level, plus runtime information. |
| [results/analysis/](results/analysis/) | Agreement, classification errors, and sensitivity analyses. |
| [results/detector/](results/detector/) | Malware detection scores and model comparisons. |
| [results/triage/](results/triage/) | Results for prioritizing calls for manual review. |
| [src/](src/) | App matching, sampling, static analysis, and labeling code. |
| [src/labeling/](src/labeling/) | Input preparation, Responses API requests, and second-pass review. |
| [src/static/](src/static/) | APK analysis, sensitive operation identification, clustering, and context construction. |
