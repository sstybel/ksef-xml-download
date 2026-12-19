import os
import sys
import json
import time
import logging
import argparse
import datetime

from ksef import ksefMisc
from ksef import ksefError
from ksef import ksefClient

str_version = "1.90"
str_app_name ="KSeF XML Invoices and UPO Downloader - ver. " + str_version
str_author = "Copyright (c) 2025 - 2026 by Sebastian Stybel, www.BONO-IT.pl"

logger = logging.getLogger(__name__)

def main():
    is_q = False
    xml_cache = {}
    
    is_linux = False
    os_str = str(sys.platform).lower()
    if (os_str == "linux" or os_str == "linux2"):
        is_linux = True

    delay_between_requests = 0.1
    
    parser = argparse.ArgumentParser(
        description='Download Invoices and UPO files from National e-Invoice System - KSeF (Krajowy System e-Faktur)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
        epilog="""
Examples:
    # Certificate authentication (XAdES) to KSeF system - requires nip (Tax ID), cert, key, and password
    %(prog)s --nip 1234567890 --cert cert.pem --key key.pem --password secret
    %(prog)s --nip 1234567890 --cert cert.pem --key key.pem --password-file pass.txt

    # Token authentication to KSeF system - requires nip (Tax ID), token
    %(prog)s --nip 1234567890 --token "your-ksef-token"
    %(prog)s --nip 1234567890 --token-file token.txt

    # With options for InvoiceList (KSeF XML Invoices) action
    %(prog)s --nip 1234567890 --token-file token.txt --env prod --date-from 2026-02-01
    %(prog)s --nip 1234567890 --token-file token.txt --env prod --subject-type Subject1
                         --output json --xml-output-dir .\\invoices-sales\\
    %(prog)s --nip 1234567890 --token-file token.txt --env prod --action InvoiceList --ksef-state-dir d:\\_test-ksef_\\state\\
                         --subject-type Subject1and2 --output json --output-dir d:\\_test-ksef_\\output\\ --download-xml
                         --xml-output-dir d:\\_test-ksef_\\invoices\\
    %(prog)s --nip 1234567890 --token "your-ksef-token" --action InvoiceList --subject-type Subject1and2and3andAuth --output csv
                         --output-append --output-dir d:\\_test-ksef_\\output\\ --output-filename list-invoices-2026.csv --download-xml
                         --xml-sub1-output-dir d:\\_test-ksef_\\inv\\sub1\\ --xml-sub2-output-dir d:\\_test-ksef_\\inv\\sub2\\
                         --xml-sub3-output-dir d:\\_test-ksef_\\inv\\sub3\\ --xml-subauth-output-dir d:\\_test-ksef_\\inv\\subauth\\
                         --ksef-state-dir d:\\_test-ksef_\\state\\
    
    # With options for SessionHistory (KSeF XML UPO sessions and KSeF XML UPO invoices) action
    %(prog)s --nip 1234567890 --token "your-ksef-token" --action SessionHistory --ksef-state-dir d:\\_test-ksef_\\state\\ 
                         --output csv --download-upo-xml --output-dir d:\\_test-ksef_\\output\\ --xml-upo-output-dir d:\\_test-ksef_\\upo\\
                         --output-filename 2026.csv --output-append
    %(prog)s --nip 1234567890 --token "your-ksef-token" --action SessionHistory --date-from 2026-07-01 --ksef-state-dir d:\\_test-ksef_\\state\\
                         --output json --download-upo-xml --output-dir d:\\_test-ksef_\\output\\ --xml-upo-output-dir d:\\_test-ksef_\\upo\\
                         --output-filename 2026.json --output-append
    %(prog)s --nip 1234567890 --token "your-ksef-token" --action SessionHistory --date-from 2026-07-01 --ksef-state-dir d:\\_test-ksef_\\state\\
                         --output csv --download-upo-xml --output-dir d:\\_test-ksef_\\output\\ --xml-upo-output-dir d:\\_test-ksef_\\upo\\
                         --output-filename 2026.csv --output-append
        """
    )

    def get_xml_cached(ksef_number):
        if ksef_number not in xml_cache:
            xml_cache[ksef_number] = client.get_invoice_xml(ksef_number)
        return xml_cache[ksef_number]

    parser.add_argument('--nip', help='NIP (Tax ID) of the entity (required for KSeF queries)', required=(not(('--help' in sys.argv) or ('-h' in sys.argv))))

    auth_cert = parser.add_argument_group('Certificate authentication (XAdES)')
    auth_cert.add_argument('--cert', help='Path to certificate file (PEM)', required=(('--nip' in sys.argv) and not(('--token' in sys.argv) or ('--token-file' in sys.argv))))
    auth_cert.add_argument('--key', help='Path to private key file (PEM)', required=('--cert' in sys.argv))
    auth_cert.add_argument('--password', help='Password for encrypted private key', required=(('--cert' in sys.argv) and not('--password-file' in sys.argv)))
    auth_cert.add_argument('--password-file', help='File containing password for private key', required=(('--cert' in sys.argv) and not('--password' in sys.argv)))

    auth_token = parser.add_argument_group('Token authentication')
    auth_token.add_argument('--token', help='KSeF authorization token', required=(('--nip' in sys.argv) and not('--cert' in sys.argv) and not('--token-file' in sys.argv)))
    auth_token.add_argument('--token-file', help='File containing KSeF token', required=(('--nip' in sys.argv) and not('--cert' in sys.argv) and not('--token' in sys.argv)))

    parser.add_argument('--env', choices=['prod', 'test', 'demo'], default='prod',
                        help='KSeF environment (default: prod)')
    parser.add_argument('--action', choices=['InvoiceList', 'SessionHistory'], default='InvoiceList',
                        help='Action to perform on KSeF (default: InvoiceList)')
    parser.add_argument('--date-from', help='Start date YYYY-MM-DD (default: 30 days ago)')
    parser.add_argument('--date-to', help='End date YYYY-MM-DD (default: today)')
    parser.add_argument('--subject-type', choices=['Subject1', 'Subject2', 'Subject3', 'SubjectAuthorized', 'Subject1and2', 'Subject1and2and3', 'Subject1and2and3andAuth'], default='Subject2',
                        help='Subject1=issued/sales, Subject2=received/purchases, Subject3=another company, SubjectAuthorized=authorised company, Subject1and2=issued/sales and received/purchases, Subject1and2and3=issued/sales, received/purchases and another company, Subject1and2and3andAuth=issued/sales, received/purchases, another company and authorised company (default subject type: Subject2)')
    parser.add_argument('--ksef-state-dir', default=None,
                        help='Path to the state file (ksef_state.json) for downloading invoices and UPO files from the KSeF system. If not provided, the state will be stored in the current directory.')    
    parser.add_argument('--output', choices=['json', 'csv', 'table'], default='json',
                        help='Output format of results to display and save to file under the name according to the pattern ksef_[invoices | upo]-output-[json | csv | txt]_YYYYMMDDhhmmss.[json / csv | txt] (default output format: json)')
    parser.add_argument('--output-dir', default=f".\\",
                        help='Directory to save output files (default: current directory)')
    parser.add_argument('--output-filename',
                        help='File name of the output file with data from the KSeF system (default name according to pattern: ksef_[invoices | upo]-output-[json | csv | txt]_YYYYMMDDhhmmss.[json | csv | txt])')    
    parser.add_argument('--output-append', action='store_true',
                        help='Appending output data to an existing output file')
    parser.add_argument('--download-xml', action='store_true',
                        help='Download full KSeF XML for each invoice')
    parser.add_argument('--download-upo-xml', action='store_true',
                        help='Download full KSeF UPO XML for each session and invoices sent to KSeF system')    
    parser.add_argument('--xml-output-dir',
                        help='Directory to save KSeF XML or UPO XML files for all types of invoices and UPO (issued/sales or/and received/purchases and/or another company and/or authorised company and/or UPO) (default: current directory)')
    parser.add_argument('--xml-sub1-output-dir',
                        help='Directory to save KSeF XML files for Subject1 - issued/sales (default: current directory)')
    parser.add_argument('--xml-sub2-output-dir',
                        help='Directory to save KSeF XML files for Subject2 - received/purchases (default: current directory)')
    parser.add_argument('--xml-sub3-output-dir',
                        help='Directory to save KSeF XML files for Subject3 - another company (default: current directory)')
    parser.add_argument('--xml-subauth-output-dir',
                        help='Directory to save KSeF XML files for SubjectAuthorized - authorised company (default: current directory)')
    parser.add_argument('--xml-upo-output-dir',
                        help='Directory to save UPO XML files for each session and invoices sent to KSeF system (default: current directory)')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Enable quiet mode, does not display messages on the screen')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Enable verbose logging (debug level) default logging to screen, if --verbose-output is provided with \'file\' value, then logging will be saved to a file ksef_verbose_log_YYYYMMDDhhmmss.log in the specified directory (default: current directory)')
    parser.add_argument('--verbose-output', choices=['screen', 'file'], default=f"screen",
                        help='Output for verbose logging (default: screen). If set to \'file\', verbose logging will be saved to a file ksef_verbose_log_YYYYMMDDhhmmss.log in the specified directory (default: current directory)')
    parser.add_argument('--verbose-log-dir', default=f".\\",
                        help='Path to the directory for verbose logging to file ksef_verbose_log_YYYYMMDDhhmmss.log. If not provided, the log file will be stored in the current directory')
    parser.add_argument('--help', '-h', action='store_true',
                        help='Show this help message and exit')

    args = parser.parse_args()

    if args.help:
        parser.print_help()
        sys.exit(0)

    if args.quiet:
        is_q = True

    verbose_mode = ""
    log_level = logging.DEBUG if args.verbose  else logging.WARNING
    if args.verbose:
        if args.verbose_output.lower().strip() == "file":
            log_dir = str(args.verbose_log_dir)
            log_dir = str(log_dir).replace('/', f"\\")
            log_dir = log_dir.replace(f"\\.\\", f".\\")
            log_dir = ksefMisc.linux_path(log_dir, is_linux=is_linux)
            os.makedirs(log_dir, exist_ok=True)
            log_filename = ksefMisc.create_filename_with_path(f"ksef_verbose_log_{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}.log", path=log_dir, is_linux=is_linux)
            verbose_mode = f"Verbose Mode: File => {log_filename}"
            logging.basicConfig(
                level=log_level,
                filename=log_filename,
                format='%(asctime)s - %(levelname)s - %(message)s'
            )
        else:
            verbose_mode = f"Verbose Mode: Screen"
            logging.basicConfig(
                level=log_level,
                format='%(asctime)s - %(levelname)s - %(message)s'
            )
    
    use_token_auth = args.token or args.token_file
    use_cert_auth = args.cert or args.key

    ksefMisc.print_app_title(app_name=str_app_name, app_author=str_author, is_quiet=is_q)

    if not args.nip:
        ksefMisc.print_consol("ERR: --nip (Tax ID) is required for KSeF system queries", file=sys.stderr, is_quiet=is_q)
        sys.exit(1)

    if not use_token_auth and not use_cert_auth:
        ksefMisc.print_consol("ERR: You must provide a token (--token/--token-file) or certificate (--cert/--key).", file=sys.stderr, is_quiet=is_q)
        sys.exit(1)

    if use_token_auth and use_cert_auth:
        ksefMisc.print_consol("ERR: You cannot use both a token and a certificate at the same time. Choose one method.", file=sys.stderr, is_quiet=is_q)
        sys.exit(1)

    token = None
    if use_token_auth:
        token = args.token
        if not token and args.token_file:
            if not os.path.exists(args.token_file):
                ksefMisc.print_consol(f"ERR: Token file not found: {args.token_file}", file=sys.stderr, is_quiet=is_q)
                sys.exit(1)
            with open(args.token_file, 'r') as f:
                token = f.read().strip()
        if not token:
            ksefMisc.print_consol("ERR: Token is empty", file=sys.stderr, is_quiet=is_q)
            sys.exit(1)

    password = None
    if use_cert_auth:
        password = args.password
        if not password and args.password_file:
            if not os.path.exists(args.password_file):
                ksefMisc.print_consol(f"ERR: Password file not found: {args.password_file}", file=sys.stderr, is_quiet=is_q)
                sys.exit(1)
            with open(args.password_file, 'r') as f:
                password = f.read().strip()

        if not args.cert or not os.path.exists(args.cert):
            ksefMisc.print_consol(f"ERR: Certificate file not found: {args.cert}", file=sys.stderr, is_quiet=is_q)
            sys.exit(1)
        if not args.key or not os.path.exists(args.key):
            ksefMisc.print_consol(f"ERR: Private key file not found: {args.key}", file=sys.stderr, is_quiet=is_q)
            sys.exit(1)

    date_from = None
    date_to = None
    if args.date_from:
        try:
            date_from = datetime.datetime.strptime(args.date_from, '%Y-%m-%d').date()
        except ValueError:
            ksefMisc.print_consol(f"ERR: Invalid date format for --date-from: {args.date_from}", file=sys.stderr, is_quiet=is_q)
            sys.exit(1)
    if args.date_to:
        try:
            date_to = datetime.datetime.strptime(args.date_to, '%Y-%m-%d').date()
        except ValueError:
            ksefMisc.print_consol(f"ERR: Invalid date format for --date-to: {args.date_to}", file=sys.stderr, is_quiet=is_q)
            sys.exit(1)

    try:
        if use_token_auth:
            client = ksefClient.ksefClient(logger=logger).from_token(
                token=token,
                environment=args.env
            )
            auth_method = "token"
        else:
            client = ksefClient.ksefClient(logger=logger).from_certificate(
                cert_path=args.cert,
                key_path=args.key,
                key_password=password,
                environment=args.env
            )
            auth_method = "certificate (XAdES)"

        if args.verbose:
            ksefMisc.print_consol(verbose_mode, is_quiet=is_q)

        ksefMisc.print_consol(f"Connecting to KSeF system (environment: {args.env})...", is_quiet=is_q)
        ksefMisc.print_consol(f"NIP (Tax ID): {args.nip}", is_quiet=is_q)
        ksefMisc.print_consol(f"Authentication method: {auth_method}", is_quiet=is_q)

        if use_token_auth:
            session_info = client.init_session_token(args.nip)
        else:
            session_info = client.init_session_xades(args.nip)

        ksefMisc.print_consol(f"Session initialized. Reference number: {session_info['reference_number']}", is_quiet=is_q)

        action = args.action
        action_label = ksefMisc.ksefActionLabels[action]
        ksefMisc.print_consol(f"Action: {action_label}", is_quiet=is_q)
        
        subject_type = args.subject_type
        subject_type_label = ksefMisc.ksefSubjectTypeLabels[subject_type]

        if args.output_filename:
            output_filename = str(args.output_filename).lower().strip()
        else:
            output_filename = ""

        output_append = False
        if args.output_append:
            output_append = True

        if args.xml_output_dir:
            xml_output_dir = str(args.xml_output_dir)
        else:
            xml_output_dir = f".\\"
        if args.xml_sub1_output_dir:
            xml_sub1_output_dir = str(args.xml_sub1_output_dir)
        else:
            xml_sub1_output_dir = xml_output_dir
        if args.xml_sub2_output_dir:
            xml_sub2_output_dir = str(args.xml_sub2_output_dir)
        else:
            xml_sub2_output_dir = xml_output_dir 
        if args.xml_sub3_output_dir:
            xml_sub3_output_dir = str(args.xml_sub3_output_dir)
        else:
            xml_sub3_output_dir = xml_output_dir
        if args.xml_subauth_output_dir:
            xml_subauth_output_dir = str(args.xml_subauth_output_dir)
        else:
            xml_subauth_output_dir = xml_output_dir
        if args.xml_upo_output_dir:
            xml_upo_output_dir = str(args.xml_upo_output_dir)
        else:
            xml_upo_output_dir = xml_output_dir

        if action == "InvoiceList":     
            ksefMisc.print_consol(f"\nDownloading invoices {subject_type_label}...", is_quiet=is_q)
            
            if date_from:
                ksefMisc.print_consol(f"Date range: {date_from} - {date_to or 'today'}", is_quiet=is_q)

            if (subject_type == "Subject1and2"):
                result = client.query_invoices(
                    subject_type="Subject1",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub1 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="Subject2",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub2 = result.get('invoices', [])

                invoicesData = {f"Subject1": invSub1, f"Subject2": invSub2}
            elif (subject_type == "Subject1and2and3"):
                result = client.query_invoices(
                    subject_type="Subject1",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub1 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="Subject2",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub2 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="Subject3",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub3 = result.get('invoices', [])

                invoicesData = {f"Subject1": invSub1, f"Subject2": invSub2, f"Subject3": invSub3}
            elif (subject_type == "Subject1and2and3andAuth"):
                result = client.query_invoices(
                    subject_type="Subject1",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub1 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="Subject2",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub2 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="Subject3",
                    date_from=date_from,
                    date_to=date_to
                )

                invSub3 = result.get('invoices', [])

                result = client.query_invoices(
                    subject_type="SubjectAuthorized",
                    date_from=date_from,
                    date_to=date_to
                )

                invSubAuth = result.get('invoices', [])

                invoicesData = {f"Subject1": invSub1, f"Subject2": invSub2, f"Subject3": invSub3, f"SubjectAuthorized": invSubAuth}
            else:            
                result = client.query_invoices(
                    subject_type=subject_type,
                    date_from=date_from,
                    date_to=date_to
                )

                invSubX = result.get('invoices', [])
                invoicesData = {f"{subject_type}": invSubX}

            ksef_state_dir = args.ksef_state_dir if args.ksef_state_dir else None
            if ksef_state_dir:
                invoicesData = ksefMisc.ksef_InvoicesCheckState(state_dir=ksef_state_dir, xml_sub1_output_dir=xml_sub1_output_dir, xml_sub2_output_dir=xml_sub2_output_dir, xml_sub3_output_dir=xml_sub3_output_dir, xml_subauth_output_dir=xml_subauth_output_dir, invoices_dict=invoicesData, is_quiet=is_q, is_save=False, is_linux=is_linux)

            invoicesDataCount = 0
            if ('Subject1' in invoicesData):
                invoicesDataCount += len(invoicesData['Subject1']) 
            if ('Subject2' in invoicesData):
                invoicesDataCount += len(invoicesData['Subject2'])
            if ('Subject3' in invoicesData):
                invoicesDataCount += len(invoicesData['Subject3'])
            if ('SubjectAuthorized' in invoicesData):
                invoicesDataCount += len(invoicesData['SubjectAuthorized'])

            if args.output_dir:
                output_dir = str(args.output_dir)
                output_dir = str(output_dir).replace('/', f"\\")
                output_dir = output_dir.replace(f"\\.\\", f".\\")
                output_dir = ksefMisc.linux_path(output_dir, is_linux=is_linux)
                os.makedirs(output_dir, exist_ok=True)
            else:
                output_dir = f".\\"

            _invoicesData = {}

            if invoicesDataCount > 0:
                for invoicesSub in invoicesData:
                    invoices = invoicesData[invoicesSub]

                    if args.download_xml:
                        if invoices:
                            if invoicesSub == "Subject1":
                                xml_path = xml_sub1_output_dir
                            elif invoicesSub == "Subject2":
                                xml_path = xml_sub2_output_dir
                            elif invoicesSub == "Subject3":
                                xml_path = xml_sub3_output_dir
                            elif invoicesSub == "SubjectAuthorized":
                                xml_path = xml_subauth_output_dir

                            _xml_output_dir = xml_path
                            _xml_output_dir = str(_xml_output_dir).replace('/', f"\\")
                            _xml_output_dir = _xml_output_dir.replace(f"\\.\\", f".\\")
                            _xml_output_dir = ksefMisc.linux_path(_xml_output_dir, is_linux)
                            ksefMisc.print_consol(f"\nDownloading KSeF XML file(s) from {ksefMisc.ksefSubjectTypeLabels[invoicesSub]} to: {_xml_output_dir}", is_quiet=is_q)
                            os.makedirs(_xml_output_dir, exist_ok=True)

                            for inv in invoices:
                                ksef_number = inv.get('ksefNumber')
                                if ksef_number:
                                    try:
                                        xml_raw = get_xml_cached(ksef_number)

                                        safe_name = ksef_number.replace('/', '_').replace(f"\\", '_')
                                        filepath = ksefMisc.create_filename_with_path(f"{safe_name}.xml", path=_xml_output_dir, is_linux=is_linux)

                                        with open(filepath, 'wb') as f:
                                            f.write(xml_raw)
                                        ksefMisc.print_consol(f"  Downloaded: {filepath}", is_quiet=is_q)

                                        if invoicesSub == "Subject1":
                                            if "Subject1" in _invoicesData:
                                                _invoicesData["Subject1"].extend([inv])
                                            else:
                                                _invoicesData.update({f"Subject1": [inv]})
                                                
                                        if invoicesSub == "Subject2":
                                            if "Subject2" in _invoicesData:
                                                _invoicesData["Subject2"].extend([inv])
                                            else:
                                                _invoicesData.update({f"Subject2": [inv]})
                                                
                                        if invoicesSub == "Subject3":
                                            if "Subject3" in _invoicesData:
                                                _invoicesData["Subject3"].extend([inv])
                                            else:
                                                _invoicesData.update({f"Subject3": [inv]})
                                                
                                        if invoicesSub == "SubjectAuthorized":
                                            if "SubjectAuthorized" in _invoicesData:
                                                _invoicesData["SubjectAuthorized"].extend([inv])
                                            else:
                                                _invoicesData.update({f"SubjectAuthorized": [inv]})

                                    except ksefError.ksefError as e:
                                        ksefMisc.print_consol(f"  Error downloading {ksef_number}: {e.message}", file=sys.stderr, is_quiet=is_q)
                    else:
                        if invoices:
                            for subject_type, invoices in invoicesData.items():
                                _invoicesData[subject_type] = invoices.copy()

            _invoicesDataCount = 0
            ksefMisc.print_consol(f"", is_quiet=is_q)
            
            if ('Subject1' in _invoicesData):
                Sub1Count = len(_invoicesData['Subject1'])
                _invoicesDataCount += Sub1Count
                ksefMisc.print_consol(f"Total invoices {ksefMisc.ksefSubjectTypeLabels['Subject1']}: {Sub1Count}", is_quiet=is_q)
            if ('Subject2' in _invoicesData):
                Sub2Count = len(_invoicesData['Subject2'])
                ksefMisc.print_consol(f"Total invoices {ksefMisc.ksefSubjectTypeLabels['Subject2']}: {Sub2Count}", is_quiet=is_q)
                _invoicesDataCount += Sub2Count
            if ('Subject3' in _invoicesData):
                Sub3Count = len(_invoicesData['Subject3'])
                ksefMisc.print_consol(f"Total invoices {ksefMisc.ksefSubjectTypeLabels['Subject3']}: {Sub3Count}", is_quiet=is_q)
                _invoicesDataCount += Sub3Count
            if ('SubjectAuthorized' in _invoicesData):
                SubAuthCount = len(_invoicesData['SubjectAuthorized'])
                ksefMisc.print_consol(f"Total invoices {ksefMisc.ksefSubjectTypeLabels['SubjectAuthorized']}: {SubAuthCount}", is_quiet=is_q)
                _invoicesDataCount += SubAuthCount
            
            ksefMisc.print_consol(f"Total invoices: {_invoicesDataCount}\n", is_quiet=is_q)

            if ksef_state_dir:
                _invoicesData = ksefMisc.ksef_InvoicesCheckState(state_dir=ksef_state_dir, xml_sub1_output_dir=xml_sub1_output_dir, xml_sub2_output_dir=xml_sub2_output_dir, xml_sub3_output_dir=xml_sub3_output_dir, xml_subauth_output_dir=xml_subauth_output_dir, invoices_dict=_invoicesData, is_quiet=is_q, is_save=True, is_linux=is_linux)
                ksefMisc.print_consol(f"", is_quiet=is_q)

            if args.output == 'json':
                ksefMisc.print_invoices_json(_invoicesData, output_path=output_dir, output_filename=output_filename, output_append=output_append, xml_sub1_output_path=xml_sub1_output_dir, xml_sub2_output_path=xml_sub2_output_dir, xml_sub3_output_path=xml_sub3_output_dir, xml_subauth_output_path=xml_subauth_output_dir, is_quiet=is_q, is_linux=is_linux)
            elif args.output == 'csv':
                    ksefMisc.print_invoices_csv(_invoicesData, output_path=output_dir, output_filename=output_filename, output_append=output_append, xml_sub1_output_path=xml_sub1_output_dir, xml_sub2_output_path=xml_sub2_output_dir, xml_sub3_output_path=xml_sub3_output_dir, xml_subauth_output_path=xml_subauth_output_dir, is_quiet=is_q, is_linux=is_linux)
            else:
                ksefMisc.print_invoices_table(_invoicesData, output_path=output_dir, is_quiet=is_q, is_linux=is_linux)
        elif action == "SessionHistory":
            ksefMisc.print_consol(f"\nDownloading session history (UPO)...", is_quiet=is_q)
            
            if date_from:
                ksefMisc.print_consol(f"Date range: {date_from} - {date_to or 'today'}", is_quiet=is_q)
            
            sessionsData = {}
            sessionsDataCount = 0
            sessionsDataSessionsCount = 0
            sessionsDataInvoicesCount = 0
            
            session_history = client.query_upo_session_history(
                date_from=date_from, 
                date_to=date_to
            )
            
            count_sessions = len(session_history['sessions'])
            delay_between_requests = round((60 / 20) * (count_sessions / 20), 2)
            ksefMisc.print_consol(f"Delay between requests: {delay_between_requests:.2f} seconds", is_quiet=is_q)
            
            for session in session_history['sessions']:
                session_ref_num = session['referenceNumber']
                session_date_creation = session['dateCreated']
                session_date_updated = session['dateUpdated']
                session_invoices_count = session['totalInvoiceCount']
                session_invoices_successful_count = session['successfulInvoiceCount']
                session_id = f"UPO_{session_ref_num}"
                
                ksefMisc.print_consol(f"History UPO session: {session_ref_num} (invoices count: {session_invoices_successful_count}/{session_invoices_count})", is_quiet=is_q)

                session_status = client.query_upo_session_status(session_ref_num)
                time.sleep(delay_between_requests)
                
                for upo_page in session_status['upo']['pages']:
                    session_status_ref_num = upo_page['referenceNumber']
                    session_status_uri = upo_page['downloadUrl']
                    session_status_uri_expiration = upo_page['downloadUrlExpirationDate']
                
                    sessionsData_status = {
                        f"SessionSubjectType": 'UPOSession', 
                        f"SessionRefNum": session_ref_num, 
                        f"SessionStatusRefNum": session_status_ref_num,                                                 
                        f"SessionDateCreation": session_date_creation, 
                        f"SessionDateUpdated": session_date_updated, 
                        f"SessionInvoicesCount": session_invoices_count, 
                        f"SessionInvoicesSuccessfulCount": session_invoices_successful_count,
                        f"SessionStatusUri": session_status_uri,
                        f"SessionStatusUriExpiration": session_status_uri_expiration                   
                    }   
                    sessionsData.update({f"{session_id}": sessionsData_status}) 
                    sessionsDataSessionsCount += 1                
                
                session_invoices = client.query_upo_session_invoices(session_ref_num)
                time.sleep(delay_between_requests)
                
                for invoice in session_invoices['invoices']:
                    session_invoices_ref_num = invoice['referenceNumber']
                    session_invoices_ksef_num = invoice['ksefNumber']
                    session_invoices_inv_num = invoice['invoiceNumber']
                    session_invoices_inv_hash = invoice['invoiceHash']
                    session_invoices_issue_date = invoice['acquisitionDate']
                    session_invoices_invoicing_date = invoice['invoicingDate']
                    session_invoices_uri = invoice['upoDownloadUrl']
                    session_invoices_uri_expiration = invoice['upoDownloadUrlExpirationDate']
                    session_invoices_mode = invoice['invoicingMode']
                    session_invoices_id = f"{session_id}_{session_invoices_ref_num}"
                    
                    sessionsData_invoices = {
                        f"SessionSubjectType": 'UPOInvoice', 
                        f"SessionRefNum": session_ref_num,
                        f"SessionInvoicesRefNum": session_invoices_ref_num,
                        f"SessionInvoicesKsefNum": session_invoices_ksef_num,
                        f"SessionInvoicesInvNum": session_invoices_inv_num,
                        f"SessionInvoicesInvHash": session_invoices_inv_hash,
                        f"SessionInvoicesIssueDate": session_invoices_issue_date,
                        f"SessionInvoicesInvoicingDate": session_invoices_invoicing_date,
                        f"SessionInvoicesUri": session_invoices_uri,
                        f"SessionInvoicesUriExpiration": session_invoices_uri_expiration,
                        f"SessionInvoicesMode": session_invoices_mode
                    }
                    sessionsData.update({f"{session_invoices_id}": sessionsData_invoices})
                    sessionsDataInvoicesCount += 1

                    ksefMisc.print_consol(f"  UPO Invoice session: {session_invoices_ref_num} (KSeF invoice number: {session_invoices_ksef_num})", is_quiet=is_q)

            sessionsDataCount = sessionsDataSessionsCount + sessionsDataInvoicesCount

            ksef_state_dir = args.ksef_state_dir if args.ksef_state_dir else None
            if ksef_state_dir:
                sessionsData = ksefMisc.ksef_UPOCheckState(state_dir=ksef_state_dir, xml_upo_output_dir=xml_upo_output_dir, upo_dict=sessionsData, is_quiet=is_q, is_save=False, is_linux=is_linux)

            if args.output_dir:
                output_dir = str(args.output_dir)
                output_dir = str(output_dir).replace('/', f"\\")
                output_dir = output_dir.replace(f"\\.\\", f".\\")
                output_dir = ksefMisc.linux_path(output_dir, is_linux=is_linux)
                os.makedirs(output_dir, exist_ok=True)
            else:
                output_dir = f".\\"

            _sessionsData = {}
            _sessionsDataCount = 0
            _sessionsDataSessionsCount = 0
            _sessionsDataInvoicesCount = 0
            
            if sessionsDataCount > 0:
                for session in sessionsData:
                    if args.download_upo_xml:
                        if session:
                            xml_path = xml_upo_output_dir
                            
                            upoType = sessionsData[session].get('SessionSubjectType')
                            
                            _xml_output_dir = xml_path
                            _xml_output_dir = str(_xml_output_dir).replace('/', f"\\")
                            _xml_output_dir = _xml_output_dir.replace(f"\\.\\", f".\\")
                            _xml_output_dir = ksefMisc.linux_path(_xml_output_dir, is_linux)
                            ksefMisc.print_consol(f"\nDownloading KSeF UPO XML file(s) from {ksefMisc.ksefUPOTypeLabels[upoType]} to: {_xml_output_dir}", is_quiet=is_q)
                            os.makedirs(_xml_output_dir, exist_ok=True)

                            if (upoType == "UPOSession"):
                                session_ref_num = sessionsData[session].get('SessionRefNum')
                                session_status_ref_num = sessionsData[session].get('SessionStatusRefNum')

                                if session_ref_num and session_status_ref_num:
                                    try:
                                        upo_xml_raw = client.get_upo_session_xml(session_ref_num, session_status_ref_num)

                                        safe_name = session.replace('/', '_').replace(f"\\", '_')
                                        filepath = ksefMisc.create_filename_with_path(f"{safe_name}.xml", path=_xml_output_dir, is_linux=is_linux)

                                        with open(filepath, 'wb') as f:
                                            f.write(upo_xml_raw)
                                        ksefMisc.print_consol(f"  Downloaded: {filepath}", is_quiet=is_q)

                                        _sessionsData.update({f"{session}": sessionsData[session]})
                                        
                                        _sessionsDataSessionsCount += 1
                                    except ksefError.ksefError as e:
                                        ksefMisc.print_consol(f"  Error downloading UPO XML for session {session_ref_num}: {e.message}", file=sys.stderr, is_quiet=is_q)
                            elif (upoType == "UPOInvoice"):
                                session_ref_num = sessionsData[session].get('SessionRefNum')
                                session_invoices_ksef_num = sessionsData[session].get('SessionInvoicesKsefNum')

                                if session_ref_num and session_invoices_ksef_num:
                                    try:
                                        upo_xml_raw = client.get_upo_invoice_xml(session_ref_num, session_invoices_ksef_num)

                                        safe_name = session.replace('/', '_').replace(f"\\", '_')
                                        filepath = ksefMisc.create_filename_with_path(f"{safe_name}.xml", path=_xml_output_dir, is_linux=is_linux)

                                        with open(filepath, 'wb') as f:
                                            f.write(upo_xml_raw)
                                        ksefMisc.print_consol(f"  Downloaded: {filepath}", is_quiet=is_q)

                                        _sessionsData.update({f"{session}": sessionsData[session]})
                                        
                                        _sessionsDataInvoicesCount += 1
                                    except ksefError.ksefError as e:
                                        ksefMisc.print_consol(f"  Error downloading UPO XML for invoice {session_invoices_ksef_num}: {e.message}", file=sys.stderr, is_quiet=is_q)
                    else:
                        if session:
                            _sessionsData.update({f"{session}": sessionsData[session]})
                            upoType = sessionsData[session].get('SessionSubjectType')
                            if (upoType == "UPOSession"):
                                _sessionsDataSessionsCount += 1
                            elif (upoType == "UPOInvoice"):
                                _sessionsDataInvoicesCount += 1

            ksefMisc.print_consol(f"", is_quiet=is_q)
            
            _sessionsDataCount = _sessionsDataSessionsCount + _sessionsDataInvoicesCount
            
            ksefMisc.print_consol(f"Total {ksefMisc.ksefUPOTypeLabels['UPOSession']}: {_sessionsDataSessionsCount}", is_quiet=is_q)
            ksefMisc.print_consol(f"Total {ksefMisc.ksefUPOTypeLabels['UPOInvoice']}: {_sessionsDataInvoicesCount}", is_quiet=is_q)
            ksefMisc.print_consol(f"Total UPO history sessions: {_sessionsDataCount}", is_quiet=is_q)
                        
            if args.output == 'json':
                ksefMisc.print_sessions_json(_sessionsData, output_path=output_dir, output_filename=output_filename, output_append=output_append, xml_upo_output_path=xml_upo_output_dir, is_quiet=is_q, is_linux=is_linux)
            elif args.output == 'csv':
                ksefMisc.print_sessions_csv(_sessionsData, output_path=output_dir, output_filename=output_filename, output_append=output_append, xml_upo_output_path=xml_upo_output_dir, is_quiet=is_q, is_linux=is_linux)
            else:
                ksefMisc.print_sessions_table(_sessionsData, output_path=output_dir, is_quiet=is_q, is_linux=is_linux)
                        
            if ksef_state_dir:
                _sessionsData = ksefMisc.ksef_UPOCheckState(state_dir=ksef_state_dir, xml_upo_output_dir=xml_upo_output_dir, upo_dict=_sessionsData, is_quiet=is_q, is_save=True, is_linux=is_linux)

        ksefMisc.print_consol(f"\nEnding session...", is_quiet=is_q)
        client.terminate_session()
        ksefMisc.print_consol("Session ended.", is_quiet=is_q)
    except ksefError.ksefError as e:
        ksefMisc.print_consol(f"\nERR-KSeF: {e.message}", file=sys.stderr, is_quiet=is_q)
        if e.response_data:
            message_details = json.dumps(e.response_data, indent=2, ensure_ascii=False)
            ksefMisc.print_consol(f"ERR-KSeF-Details: {message_details}", file=sys.stderr, is_quiet=is_q)
        sys.exit(1)
    except Exception as e:
        ksefMisc.print_consol(f"\nERR-Unexpected: {e}", file=sys.stderr, is_quiet=is_q)
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()
