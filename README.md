# KS<span style="color: red">e</span>F **XML** Download

<a href="https://github.com/sstybel/ksef-xml-download/releases/latest"><img alt="Static Badge" src="https://img.shields.io/badge/download-red?style=for-the-badge&label=stable&color=%23FF0000&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download%2Freleases%2Flatest"></a> ![GitHub Release](https://img.shields.io/github/v/release/sstybel/ksef-xml-download?sort=date&display_name=release&style=for-the-badge&logo=github&label=release&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download) ![GitHub Downloads (all assets, all releases)](https://img.shields.io/github/downloads/sstybel/ksef-xml-download/total?style=for-the-badge&logo=github&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download)

A tool for downloading **invoices** and **UPO** in **XML** format from the National e-Invoice System ([**KS<span style="color: red">e</span>F** - **K**rajowy **S**ystem **<span style="color: red">e</span>-F**aktur](https://ksef.podatki.gov.pl/)) - https://ksef.podatki.gov.pl/.

The repository of this tool is based on a fork originating from:
1. https://github.com/Pafkaja/ksef_faktury_list ([**@Pafkaja (PaFka)**](https://github.com/Pafkaja))
2. https://github.com/CIRFMF/ksef-pdf-generator ([**@CIRF**](https://github.com/CIRFMF))

The application can list and download in **XML** format a set of available:
* purchase invoices (received) (**Subject1**),
* sales invoices (issued) (**Subject2**),
* another company invoices (**Subject3**),
* authorised company invoices (**SubjectAuthorized**),
* UPO for each sent session to KSeF system (**UPOSession**),
* UPO for each sent invoices to KSeF system (**UPOInvoice**).

In the application, you can specify the time interval within which invoices and UPO will be downloaded from the **KSeF** system. 

Authentication to the **KSeF** system can be performed using authentication based on `certificates` issued in the **KSeF** system, as well as using a `token` issued in **KSeF**.

Additionally, a status file (`ksef_state.json`) of downloaded documents (invoices) can be generated to avoid redundant downloading of documents that have already been downloaded. 

The software's main feature allows you to download purchase invoices (*Subject1*) and sales invoices (*Subject2*), with their storage locations separated into different locations (folders). In addition, the result file is generated in one of three formats (**JSON**, **TXT**, and **CSV**). 

The output file in **JSON** format can be used by the [**KSeF PDF Generator**](https://github.com/sstybel/ksef-pdf-generator) tool to generate a visualization of invoices and UPO in **PDF** format, based on invoices and UPO downloaded in **XML** format from the **KSeF** system. This solution simplifies the process of converting invoices and UPO to **PDF** format, as the output file contains the location of the **XML** invoice and UPO files. 

Since version [**1.20 releases**](https://github.com/sstybel/ksef-xml-download/releases/tag/1.20), one parameter have been added:
* Silent mode (default: disabled)

Starting with version [**1.30 releases**](https://github.com/sstybel/ksef-xml-download/releases/tag/1.30), one parameter have been added:
* Appending output data to an existing output file for **JSON** and **CSV** format (default: overwritten existing output file)

In version [**1.40 releases**](https://github.com/sstybel/ksef-xml-download/releases/tag/1.40) releases, fixes have been made to the generation of invoice verification links in the **KSeF** system.

In version [**1.45 releases**](https://github.com/sstybel/ksef-xml-download/releases/tag/1.45) releases, this patch fixes minor bugs and improves the tool's performance in terms of optimizing incremental invoice downloads from the **KSeF** system.

In version [**1.90 releases**](https://github.com/sstybel/ksef-xml-download/releases/tag/1.90) releases, this update adds additional functionality for retrieving invoices from the **KSeF** system:
* invoices issued by another company (**Subject3**),
* authorized company invoices (**SubjectAuthorized**).

Additionally, functionality has been implemented to retrieve shipping confirmations to the **KSeF** system (**UPO XML**):
* **UPO** for each session sent to the **KSeF** system (**UPOSession**),
* **UPO** for each invoice sent to the **KSeF** system (**UPOInvoice**).

Additional metadata has been added to the state file (`ksef_state.json`).

Furthermore, this update fixes minor bugs and improves the tool’s performance by optimizing the retrieval of incremental invoices from the **KSeF** system.

Be sure to check out and download this tool as well: [**KSeF PDF Generator**](https://github.com/sstybel/ksef-pdf-generator)

&nbsp;

![Example Screen-Shot ](https://github.com/sstybel/ksef-xml-download/blob/main/images/screen01.png)

## Syntax of the `ksef-xml-download.exe`

**Usage:** `ksef-xml-download.exe` `--nip NIP` [`--cert CERT`] [`--key KEY`] [`--password PASSWORD`] [`--password-file PASSWORD_FILE`] [`--token TOKEN`] [`--token-file TOKEN_FILE`] [`--env {prod | test | demo}`] [`--action {InvoiceList | SessionHistory}`] [`--date-from DATE_FROM`] [`--date-to DATE_TO`] [`--subject-type {Subject1 | Subject2 | ,Subject3 | SubjectAuthorized | Subject1and2 | Subject1and2and3 | Subject1and2and3andAuth}`] [`--ksef-state-dir KSEF_STATE_DIR`] [`--output {json | csv | table}`] [`--output-dir OUTPUT_DIR`] [`--output-filename OUTPUT_FILENAME`] [`--output-append`] [`--download-xml`] [`--download-upo-xml`] [`--xml-output-dir XML_OUTPUT_DIR`] [`--xml-sub1-output-dir XML_SUB1_OUTPUT_DIR`] [`--xml-sub2-output-dir XML_SUB2_OUTPUT_DIR`] [`--xml-sub3-output-dir XML_SUB3_OUTPUT_DIR`] [`--xml-subauth-output-dir XML_SUBAUTH_OUTPUT_DIR`] [`--xml-upo-output-dir XML_UPO_OUTPUT_DIR`] [`--quiet`] [`--verbose`] [`--verbose-output {screen | file}`] [`--verbose-log-dir VERBOSE_LOG_DIR`] [`--help`]

**Options:**
* `--nip NIP` - **NIP** (Tax ID) of the entity (required for **KSeF** queries)
* `--env {prod | test | demo}` - **KSeF** environment (default: `prod`)
* `--action {InvoiceList | SessionHistory}` - Action to perform on KSeF (default: `InvoiceList`)
* `--date-from DATE_FROM` - Start date YYYY-MM-DD (default: 30 days ago)
* `--date-to DATE_TO` - End date YYYY-MM-DD (default: today)
* `--subject-type {Subject1 | Subject2 | Subject3 | SubjectAuthorized | Subject1and2 | Subject1and2and3 | Subject1and2and3andAuth}`
**Subject1** => issued/sales, **Subject2** => received/purchases, **Subject3** => another company, **SubjectAuthorized** => authorised company, **Subject1and2** => issued/sales and received/purchases, **Subject1and2and3** => issued/sales, received/purchases and another company, **Subject1and2and3andAuth** => issued/sales, received/purchases, another company and authorised company (default subject type: `Subject2`)
* `--ksef-state-dir KSEF_STATE_DIR` - Path to the state file (`ksef_state.json`) for downloading invoices and **UPO** files from the KSeF system. If not provided, the state will be stored in the current directory.
* `--output {json | csv | table}` - Output format of results to display and save to file under the name according to the pattern `ksef_[invoices | upo]-output-[json | csv | txt]_YYYYMMDDhhmmss.[json / csv | txt]` (default output format: `json`)
* `--output-dir OUTPUT_DIR` - Directory to save output files (default: current directory)
* `--output-filename OUTPUT_FILENAME` - File name of the output file with data from the **KSeF** system (default name according to pattern: `ksef_[invoices | upo]-output-[json | csv | txt]_YYYYMMDDhhmmss.[json | csv | txt]`)
* `--output-append` - Appending output data to an existing output file
* `--download-xml` - Download full **KSeF XML** for each invoice
* `--download-upo-xml` - Download full **KSeF UPO XML** for each session and invoices sent to **KSeF** system
* `--xml-output-dir XML_OUTPUT_DIR` - Directory to save **KSeF XML** or **UPO XML** files for all types of invoices and UPO (issued/sales or/and received/purchases and/or another company and/or authorised company and/or UPO) (default: current directory)
* `--xml-sub1-output-dir XML_SUB1_OUTPUT_DIR` - Directory to save KSeF **XML** files for **Subject1 - issued/sales** (default: current directory)
* `--xml-sub2-output-dir XML_SUB2_OUTPUT_DIR` - Directory to save KSeF **XML** files for **Subject2 - received/purchases** (default: current directory)
* `--xml-sub3-output-dir XML_SUB3_OUTPUT_DIR` - Directory to save KSeF **XML** files for **Subject3 - another company** (default: current directory)
* `--xml-subauth-output-dir XML_SUBAUTH_OUTPUT_DIR` - Directory to save KSeF **XML** files for **SubjectAuthorized - authorised company** (default: current directory)
* `--xml-upo-output-dir XML_UPO_OUTPUT_DIR` - Directory to save **UPO XML** files for each session and invoices sent to **KSeF** system (default: current directory)
* `--quiet`, `-q` - Enable quiet mode, does not display messages on the screen
* `--verbose`, `-v` - Enable verbose logging (**debug level**) default logging to `screen`, if `--verbose-output` is provided with `file` value, then logging will be saved to a file `ksef_verbose_log_YYYYMMDDhhmmss.log` in the specified directory (default: current directory)
* `--verbose-output {screen | file}` - Output for verbose logging (default: `screen`). If set to `file`, verbose logging will be saved to a file `ksef_verbose_log_YYYYMMDDhhmmss.log` in the specified directory (default: current directory)
* `--verbose-log-dir VERBOSE_LOG_DIR` - Path to the directory for verbose logging (**debug level**) to file `ksef_verbose_log_YYYYMMDDhhmmss.log`. If not provided, the log file will be stored in the current directory
* `--help`, `-h` - Show this help message and exit

**Certificate authentication (XAdES):**
* `--cert CERT` - Path to certificate file (**PEM**)
* `--key KEY` - Path to private key file (**PEM**)
* `--password PASSWORD` - Password for encrypted private key
* `--password-file PASSWORD_FILE` - File containing password for private key

**Token authentication:**
* `--token TOKEN` - **KSeF** authorization token
* `--token-file TOKEN_FILE` - File containing **KSeF** token

## Examples

<br>

> Certificate authentication (XAdES) to **KSeF** system - requires **NIP** (Tax ID), cert, key, and password

```sh
ksef-xml-download.exe --nip 1234567890 --cert cert.pem --key key.pem --password secret

ksef-xml-download.exe --nip 1234567890 --cert cert.pem --key key.pem --password-file pass.txt
```
> Token authentication to **KSeF** system - requires **NIP** (Tax ID), token

```sh
ksef-xml-download.exe --nip 1234567890 --token "your-ksef-token"

ksef-xml-download.exe --nip 1234567890 --token-file token.txt
```

> With options for InvoiceList (**KSeF XML Invoices**) action

```sh
    ksef-xml-download.exe --nip 1234567890 --token-file token.txt --env prod --date-from 2026-02-01
    ksef-xml-download.exe --nip 1234567890 --token-file token.txt --env prod --subject-type Subject1
                         --output json --xml-output-dir .\invoices-sales\
    ksef-xml-download.exe --nip 1234567890 --token-file token.txt --env prod --action InvoiceList --ksef-state-dir d:\_test-ksef_\state\
                         --subject-type Subject1and2 --output json --output-dir d:\_test-ksef_\output\ --download-xml
                         --xml-output-dir d:\_test-ksef_\invoices\
    ksef-xml-download.exe --nip 1234567890 --token "your-ksef-token" --action InvoiceList --subject-type Subject1and2and3andAuth --output csv
                         --output-append --output-dir d:\_test-ksef_\output\ --output-filename list-invoices-2026.csv --download-xml
                         --xml-sub1-output-dir d:\_test-ksef_\inv\sub1\ --xml-sub2-output-dir d:\_test-ksef_\inv\sub2\
                         --xml-sub3-output-dir d:\_test-ksef_\inv\sub3\ --xml-subauth-output-dir d:\_test-ksef_\inv\subauth\
                         --ksef-state-dir d:\_test-ksef_\state\
```

> With options for SessionHistory (**KSeF XML UPO sessions** and **KSeF XML UPO invoices**) action

```sh
    ksef-xml-download.exe --nip 1234567890 --token "your-ksef-token" --action SessionHistory --ksef-state-dir d:\_test-ksef_\state\
                         --output csv --download-upo-xml --output-dir d:\_test-ksef_\output\ --xml-upo-output-dir d:\_test-ksef_\upo\
                         --output-filename 2026.csv --output-append
    ksef-xml-download.exe --nip 1234567890 --token "your-ksef-token" --action SessionHistory --date-from 2026-07-01 --ksef-state-dir d:\_test-ksef_\state\
                         --output json --download-upo-xml --output-dir d:\_test-ksef_\output\ --xml-upo-output-dir d:\_test-ksef_\upo\
                         --output-filename 2026.json --output-append
    ksef-xml-download.exe --nip 1234567890 --token "your-ksef-token" --action SessionHistory --date-from 2026-07-01 --ksef-state-dir d:\_test-ksef_\state\
                         --output csv --download-upo-xml --output-dir d:\_test-ksef_\output\ --xml-upo-output-dir d:\_test-ksef_\upo\
                         --output-filename 2026.csv --output-append
```

&nbsp;

![Example Screen-Shot ](https://github.com/sstybel/ksef-xml-download/blob/main/images/screen01.png)

## Download

<a href="https://github.com/sstybel/ksef-xml-download/releases/latest"><img alt="Static Badge" src="https://img.shields.io/badge/download-red?style=for-the-badge&label=stable&color=%23FF0000&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download%2Freleases%2Flatest"></a> ![GitHub Release](https://img.shields.io/github/v/release/sstybel/ksef-xml-download?sort=date&display_name=release&style=for-the-badge&logo=github&label=release&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download) ![GitHub Downloads (all assets, all releases)](https://img.shields.io/github/downloads/sstybel/ksef-xml-download/total?style=for-the-badge&logo=github&link=https%3A%2F%2Fgithub.com%2Fsstybel%2Fksef-xml-download)

##  GitHub

[![GitHub Stats](https://github-stats-extended.vercel.app/api?username=sstybel&rank_icon=github&show=reviews%2Cdiscussions_started%2Cdiscussions_answered%2Cprs_merged%2Cprs_merged_percentage%2Cprs_commented%2Cprs_reviewed%2Cissues_commented%2Ccontributions%2Call_time_contribs&show_icons=true&include_all_commits=true&theme=aura_dark)](https://github-stats-extended.vercel.app/api?username=sstybel&rank_icon=github&show=reviews%2Cdiscussions_started%2Cdiscussions_answered%2Cprs_merged%2Cprs_merged_percentage%2Cprs_commented%2Cprs_reviewed%2Cissues_commented%2Ccontributions%2Call_time_contribs&show_icons=true&include_all_commits=true&theme=aura_dark)&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;[![GitHub Stats](https://github-stats-extended.vercel.app/api/top-langs?username=sstybel&langs_count=6&theme=monokai)](https://github-stats-extended.vercel.app/api/top-langs?username=sstybel&langs_count=6&theme=monokai)

&nbsp;

---

## Copyright &copy; 2025 - 2026 by Sebastian Stybel, [www.BONO-IT.pl](https://www.bono-it.pl/)
