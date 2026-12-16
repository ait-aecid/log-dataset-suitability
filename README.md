# Recovering ATT&CK techniques from log text

This pipeline measures how many of the ATT&CK techniques an attack log dataset documents
can be recovered from its raw log text with simple command patterns. It is the code of the
paper *Three Conditions for Recovering ATT&CK Techniques from Public Attack Log Datasets*
and reproduces its recall results from the public datasets (see
[Reproducing the paper](#reproducing-the-papers-recall-results)).

The code contains nothing dataset-specific. One YAML file describes a dataset: where its
logs are, which rows belong to the attack, and which techniques it documents.

## How it works

| Step | Command | What it does | Output in `outputs/<name>/` |
|---|---|---|---|
| 1 | `normalize` | Reads the raw logs, one row per line or record, finds the timestamp and marks each row as attack or background | `normalized.csv` |
| 2 | `match` | Runs the technique catalog over every row and counts the matches in attack and background rows | `matches.json`, `evidence.csv` |
| 3 | `query` | Optional. Checks whether the executed commands appear in the logs at all (command-as-query) | `query.json` |
| 4 | `score` | Compares the predicted techniques with the dataset's reference techniques | `score.json` |

**Catalog** (`pipeline/catalog.py`). 74 ATT&CK techniques, each with lowercase keywords and
a regular expression for typical commands and tools. A row matches a technique when its
text contains one of the keywords and the expression matches. The first version of the
catalog had 56 entries; the 18 added later are listed in `ADDED_PATTERNS`.

**Enrichment filter** (`pipeline/match.py`, `pipeline/score.py`). A pattern that also fires
on ordinary activity says nothing about the attack. With A the attack rows, B the
background rows and h_A(t), h_B(t) the rows of each that match technique t,

    E(t) = (h_A(t) / |A|) / (h_B(t) / |B|)
    P    = {t : h_A(t) >= m  and  (h_B(t) = 0  or  E(t) > tau)}

The predicted set P uses tau = 2 and m = 1 unless a dataset file or `--tau` and
`--min-hits` say otherwise. The filter uses only the attack/background split, never the
reference techniques.

**Scoring** (`pipeline/score.py`). For a dataset with reference techniques G:

- **recall** |P ∩ G| / |G|, with a 95 % Wilson interval
- **unreferenced ratio** |P \ G| / |P|, the share of predictions outside G. These are not
  necessarily false positives, because reference sets can miss techniques that occurred.
- **first 56**: the hits without the 18 patterns added to the catalog later
- **sensitivity**: the hits for every tau in 1.5, 2, 3, 5, 10 and m in 1, 2, 5, 10
- **parent credit**, and how many reference techniques ATT&CK v18.1 links to command or
  process data

With several datasets, `score` also prints the pooled recall of each dataset group
(`groups:` in the dataset files) and of all datasets, and the range of each group's pooled
recall over the 20 sensitivity settings. `--compare A B` runs a two-sided Fisher exact
test between the pooled recall of A and of B, where A and B are comma-separated dataset or
group names. Pooled values sum hits, references and predictions over datasets.

**Command-as-query** (`pipeline/query.py`). Each executed command is split into query
tokens. A technique is reachable if a log row contains a token of one of its commands. In
`window` scope the row must also fall between the command and the next one. If the
commands never reach the logs, no pattern can find them, so this bounds recall. This step
is not needed for the recall results and is a simplified version of the paper's
observability analysis.

## Setup

Python 3.11 or later.

    python -m venv .venv
    .venv/bin/pip install -r requirements.txt      # Windows: .venv\Scripts\pip

## Try it

`datasets/example.yml` describes a few synthetic log lines from a web server, a database
server and the attacker's machine:

    python run.py all datasets/example.yml

It prints the per-technique counts and the score: 4 of 10 reference techniques recovered.
`ps aux` and `crontab` are dropped by the enrichment filter because the administrator also
runs them before the attack. `nmap` and `hydra` appear only on the attacker's machine,
which is excluded. The catalog has no entry for `chmod` (T1222.002), and `cat /etc/passwd`
matches T1087 but not the sub-technique T1087.001 that the example lists.

## Reproducing the paper's recall results

`datasets/paper/` holds one file for each of the paper's 13 evaluation units. Each file
records the unit's reference techniques, which raw files are read, how attack rows are
marked and what is excluded. The paths in them point to a `data/` folder next to
`run.py` (ignored by git).

### 1. Download the datasets

| Unit(s) | Dataset file(s) | Download | Put in |
|---|---|---|---|
| CAM-LDS s1 to s7 | `cam-lds-s1.yml` to `cam-lds-s7.yml` | the 34 scenario archives of the CAM-LDS release, Zenodo [10.5281/zenodo.18861762](https://doi.org/10.5281/zenodo.18861762) | `data/cam-lds/` as `.zip`, not extracted |
| AIT-LDSv2.0 Santos, Wilson, Russell-Mitchell | `ait-santos.yml`, `ait-wilson.yml`, `ait-russell-mitchell.yml` | the scenarios `santos`, `wilson` and `russellmitchell` of the AIT Log Data Set V2.0, Zenodo [record 5789064](https://zenodo.org/records/5789064) | `data/ait/santos/` etc., extracted, each with `gather/`, `labels/` and `dataset.yml` |
| DARPA OpTC, day 1 | `optc-day1.yml` | the eCAR files `AIA-201-225.ecar-2019-09-23-sysclient0201.json.gz`, `AIA-401-425.ecar-2019-09-23-sysclient0402.json.gz` and `AIA-651-675.ecar-2019-09-23-sysclient0660.json.gz` of the [OpTC release](https://github.com/FiveDirections/OpTC-data) | `data/optc/`, or point `logs:` at the 2019-09-23 archive that contains them |
| ATLASv2 | `atlasv2.yml` | the ATLASv2 release ([arXiv:2401.01341](https://arxiv.org/abs/2401.01341)) | `data/atlasv2/`, the folder that holds `data/attack/` and `data/benign/` |
| DARPA TC E5, CADETS | `cadets-e5.yml` | the CDM 20 Avro parts `ta1-cadets-1-e5-official-2.bin.86.gz`, `.bin.99.gz` and `.bin.116.gz` of the [Transparent Computing E5 release](https://github.com/darpa-i2o/Transparent-Computing) | `data/cadets/` |

The CAM-LDS archives contain real attack tools. Virus scanners may delete them when the
archives are extracted, which is one reason the pipeline reads the archives directly. If
you keep your data elsewhere, change the `logs:` (and for AIT `line_labels:`) paths in the
dataset files.

### 2. Run

    python run.py all datasets/paper/*.yml \
        --compare OpTC AIT-LDSv2.0 --compare OpTC CAM-LDS --compare CAM-LDS AIT-LDSv2.0 \
        --compare cam-lds-s1 OpTC \
        --compare OpTC,CAM-LDS AIT-LDSv2.0,ATLASv2,CADETS \
        --compare cam-lds-s1,cam-lds-s2,cam-lds-s3,cam-lds-s4 cam-lds-s5,cam-lds-s6,cam-lds-s7 \
        --compare cam-lds-s2,cam-lds-s3,cam-lds-s4 cam-lds-s5,cam-lds-s6,cam-lds-s7

Normalization reads about 50 million rows and is the slow step; `match` and `score` can be
rerun alone afterwards. For the comparison at m = 10 in Table 1(b), run
`python run.py score datasets/paper/*.yml --min-hits 10 --compare OpTC AIT-LDSv2.0`.

### 3. Expected results

| Unit | Rows | Attack rows | Hits / reference | Recall |
|---|---:|---:|---:|---:|
| DARPA OpTC day 1 | 2,513,500 | 62,299 | 9/16 | 0.562 |
| CAM-LDS s1 | 11,186,407 | 1,543,298 | 15/38 | 0.395 |
| CAM-LDS s2 | 821,622 | 8,871 | 2/27 | 0.074 |
| CAM-LDS s3 | 3,715,863 | 213,016 | 2/30 | 0.067 |
| CAM-LDS s4 | 701,915 | 13,119 | 1/10 | 0.100 |
| CAM-LDS s5 | 353,770 | 806 | 0/4 | 0.000 |
| CAM-LDS s6 | 7,166,238 | 1,107,459 | 2/18 | 0.111 |
| CAM-LDS s7 | 546,507 | 16,675 | 2/22 | 0.091 |
| AIT-LDSv2.0 Santos | 3,655,082 | 47,367 | 5/24 | 0.208 |
| AIT-LDSv2.0 Wilson | 6,280,161 | 494,125 | 5/25 | 0.200 |
| AIT-LDSv2.0 Russell-Mitchell | 3,352,562 | 61,862 | 4/23 | 0.174 |
| ATLASv2 | 100,938 | 10,617 | 2/17 | 0.118 |
| DARPA CADETS E5 | 9,691,319 | 4,833,691 | 0/7 | 0.000 |
| **All** | | | **49/261** | **0.188** |

Rows count every normalized row; for CAM-LDS this includes the attacker machine's rows,
which `match` skips. Attack rows are those `match` counts. Pooled, the unreferenced ratio
is 0.59, the first 56 patterns give 32 of 261 hits, and the pooled recall of OpTC is
highest in all 20 sensitivity settings. The Fisher tests give the p-values of the paper's
Table 1(b):

| Comparison | Hits | p |
|---|---|---:|
| OpTC vs AIT-LDSv2.0 | 9/16 vs 14/72 | 0.005 |
| OpTC vs CAM-LDS | 9/16 vs 24/149 | 0.0008 |
| CAM-LDS vs AIT-LDSv2.0 | 24/149 vs 14/72 | 0.57 |
| CAM-LDS s1 vs OpTC | 15/38 vs 9/16 | 0.37 |
| OpTC and CAM-LDS vs the other three | 33/165 vs 16/96 | 0.62 |
| CAM-LDS s1 to s4 vs s5 to s7 | 20/105 vs 4/44 | 0.15 |
| CAM-LDS s2 to s4 vs s5 to s7 | 5/67 vs 4/44 | 0.74 |
| OpTC vs AIT-LDSv2.0 at m = 10 | 4/16 vs 6/72 | 0.08 |

Pooled recall over the 20 settings (Table 1(c)): OpTC 0.25 to 0.56, CAM-LDS 0.09 to 0.16,
AIT-LDSv2.0 0.08 to 0.19, ATLASv2 0 to 0.12, CADETS 0 to 0.14.

### What each dataset file encodes

- **CAM-LDS.** Every log file of the victim machines below each simulation, read straight
  from the archives with the file rules of the dataset file. Attack rows are the victim
  machines' rows (not the `wazuh` monitoring host) between the first and the last step
  start in the simulation's `attacker/logs/attackmate.json`; the windows are listed in the
  files. The attacker machine is excluded. Reference techniques: the techniques of the
  scenario's steps in `attackmate.json`.
- **AIT-LDSv2.0.** The log files below `gather/*/logs/`, without Suricata. Attack rows are
  the lines the dataset's own label files (`labels/`) label. Blank lines are kept, as they
  count towards the attack and background sizes. Reference techniques: the dataset's label
  step names, mapped by hand to ATT&CK.
- **DARPA OpTC.** The eCAR records of the three hosts the red team used on day 1, within the
  red team's window plus 10 minutes. Attack rows are the records of the red team's agent
  processes and their children, by process ID from the red team ground truth report.
  Reference techniques: that report.
- **ATLASv2.** The Sysmon exports of both hosts: all attack scenarios as attack rows, the
  last cumulative benign export as background. Rows that name the operators' capture and
  export tools (`tshark`, `eventvwr`, `wireshark`) are excluded. Reference techniques: the
  documented techniques of the ten scenarios.
- **DARPA CADETS.** The CDM records of the 2019-05-17 attack window plus 2 minutes from part
  116, and as background the same hour two days earlier from the first 8 million records
  of part 86. Attack rows are those inside the report's attack windows. Reference
  techniques: the engagement report.

### How this was checked

The paper's numbers were computed with an earlier, dataset-specific version of this code.
This version was checked against it as follows:

- **Recall, all 13 units.** `match` on the normalized corpora of the paper's runs gives the
  same row, attack and background counts, the same per-technique hit counts and enrichment
  values and the same predicted sets as those runs. `score` reproduces every unit's hits at
  all 20 sensitivity settings, the 56-pattern hits and the paper's pooled values.
- **CAM-LDS, from the Zenodo archives.** `normalize` produces corpora identical to those of
  the paper's runs, row for row (host, file, line, message, timestamp, label), for all seven
  scenarios.
- **AIT-LDSv2.0.** On a subset of Santos, `normalize` with each of the three AIT dataset
  files gives the same rows, messages, hosts and attack labels as the original code. Only
  the timestamp column differs; AIT labels come from the label files, so timestamps do not
  affect recall.
- **OpTC, ATLASv2 and CADETS.** The record readers give the same rows, messages and labels
  as the original code on synthetic files with the same structure. The raw files of these
  three datasets were not available for a run from the download, so this is the least
  tested part.

## Adding a dataset

1. **Copy `datasets/example.yml`** and set `name`, `logs` (folders or archives with the raw
   logs) and `host_level` (which folder level below `logs` names the host).
2. **Mark the attack rows** with one or more of `attack_windows`, `attack_lines`,
   `line_labels`, `attack_files` or `attack_processes` (see below). A row is background
   unless one of them marks it.
3. **List the reference techniques** the dataset documents under `reference_techniques`.
4. **Optionally list the executed commands** under `commands` (time, command, techniques,
   optionally hosts) to get the command-as-query ceiling.
5. **Exclude what a defender would not see or what is not the attack:** `exclude_hosts`
   for the attacker's own machine, `exclude_text` for the tools that collected the data.
6. Run `python run.py all datasets/<your file>.yml`.

## Dataset file reference

**Reading the logs (step 1)**

| Key | Meaning |
|---|---|
| `logs` | One path or a list: folders, `.zip` or `.tar` archives. Relative to the dataset file. |
| `format` | `text` (default), `ecar` (JSON lines, as in DARPA OpTC), `windows-xml` (Windows event XML exports, e.g. Sysmon) or `cdm` (DARPA Transparent Computing CDM Avro). `pipeline/records.py` describes how a record becomes a row. |
| `include`, `exclude` | Shell wildcards matched case-insensitively against each file's path relative to its folder or archive; `*` also matches `/`. Default: every file, except common binary and archive suffixes for text logs. |
| `host_level` | Folder level below the root that names the host, or a list of levels joined with `/` (`[0, 1]`). For `ecar` and `cdm` the host comes from the record. |
| `year` | Year for syslog lines, which carry none. |
| `keep_blank_lines` | Keep blank lines as rows (default `false`). |
| `binary_check_bytes` | A text file with a null byte in its first N bytes is skipped as binary (default 4096). |
| `keep_between` | Structured formats: keep only records in these `[start, end]` periods. |
| `max_records` | Structured formats: `{file pattern: N}` reads only the first N records of matching files. |
| `message_prefix` | `windows-xml`: text that starts each message (default: the event's channel). |

**Marking attack rows (step 1)**

| Key | Meaning |
|---|---|
| `attack_windows` | List of `{start, end, hosts}`: rows with a timestamp in the window, on one of the hosts (all hosts if left out). |
| `attack_lines` | CSV with columns `source_file,line_no`. |
| `line_labels`, `line_labels_strip` | Folder of label files mirroring the log files, one JSON object per labelled line with `line` and `labels` (the AIT format). The label file of `a/b/c.log` is `<line_labels>/<path without its first line_labels_strip parts>`. |
| `attack_files` | File patterns whose rows are all attack rows. |
| `attack_processes` | `{host: [process IDs]}`: records of these processes and of their children (`ecar`). |

Host names in `attack_windows`, `exclude_hosts` and `commands` are whole names,
case-insensitive, and may use wildcards (`web-*`, `*/attacker`).

**Matching and scoring (steps 2 to 4)**

| Key | Meaning |
|---|---|
| `exclude_hosts` | Rows of these hosts are ignored. |
| `exclude_text` | Rows containing one of these strings are ignored. |
| `decode` | `base64` (PowerShell `-enc`) and/or `hex` (auditd `proctitle=`/`cmd=`): match the decoded text as well. |
| `min_enrichment`, `min_attack_hits` | tau and m of the filter (default 2 and 1). |
| `groups` | Group names for pooled results and `--compare`. |
| `reference_techniques` | The techniques the dataset documents. |
| `commands` | Executed commands for command-as-query: `{time, cmd, techniques, hosts}`. |
| `normalized` | Use an existing normalized CSV instead of step 1. |

**Logs in other formats** need a small converter that writes the normalized CSV itself,
with the columns `host`, `source_file`, `line_no`, `timestamp` (UTC ISO 8601, empty if
unknown), `is_attack` (`True`/`False`) and `message`. Set `normalized:` to its output and
leave out `logs:`; `all` then starts at step 2.

## Commands

    python run.py normalize DATASET.yml [...]
    python run.py match DATASET.yml [...]
    python run.py query DATASET.yml [...]
    python run.py score DATASET.yml [...] [--tau T] [--min-hits M] [--compare A B ...]
    python run.py all DATASET.yml [...] [--tau T] [--min-hits M] [--compare A B ...]

`--compare` can be given several times.

## ATT&CK data

`config/attack_v18_1_data_components.json` lists, for every live ATT&CK v18.1 technique,
the data components its detection strategies reference. To rebuild it, or to use another
ATT&CK version, download `enterprise-attack-<version>.json` from
https://github.com/mitre-attack/attack-stix-data and run

    python run.py attack-table enterprise-attack-18.1.json

## Known limitations

**Catalog**
- **Keywords decide first.** A row is only tested against a pattern if it contains one of
  the pattern's keywords. A few pattern alternatives contain none of them and can never
  fire; for example `unshadow` (T1003.008), or `ls` followed by two spaces (T1083). The
  catalog is kept as it was used for the published results.
- **`ssh -l` counts as tunneling.** The T1572 pattern `ssh -[LR]` is case-insensitive, so
  the ordinary login flag `-l` also matches.
- **One line can count for several techniques**, and some patterns are broad (any `wget` or
  `curl` URL also counts as T1071.001).
- **The catalog was written with the studied datasets in view.** Recall on a new dataset
  may be lower.

**Labels and filter**
- **The labels come from the dataset's ground truth.** The enrichment filter never sees the
  reference techniques, but it does depend on the attack/background split.
- **Rows without a timestamp are background** when attack windows mark the attack, even if
  they belong to it. Line labels avoid this.
- **There is no minimum support by default.** A technique with one attack hit and no
  background hit is kept. The sensitivity settings show how much recall depends on such
  techniques.

**Scores**
- **The command-as-query ceiling and recall can use different denominators.** The ceiling
  counts the techniques under `commands:`, recall counts `reference_techniques`.
- **The confidence interval and the Fisher test treat reference techniques as independent
  draws.** They are not across datasets, so read both as descriptive.

## License

The code is licensed under the GNU General Public License v3.0; see [LICENSE](LICENSE).

`config/attack_v18_1_data_components.json` is derived from MITRE ATT&CK® and is not
covered by the GPL. It is provided under the
[ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/):

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission
of The MITRE Corporation.
