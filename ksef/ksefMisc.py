import os
import json
import datetime
from typing import IO

ksefActionLabels = {
    "InvoiceList": "Download invoices list",
    "SessionHistory": "Download session history - UPO"
}

ksefSubjectTypeLabels = {
    "Subject1and2": "issued (sales) and received (purchases) - Subject1 and Subject2",
    "Subject1and2and3": "issued (sales), received (purchases) and another company - Subject1, Subject2 and Subject3",
    "Subject1and2and3andAuth": "issued (sales), received (purchases), another company and authorised company - Subject1, Subject2, Subject3 and SubjectAuthorized",
    "Subject1": "issued (sales) - Subject1",
    "Subject2": "received (purchases) - Subject2",
    "Subject3": "another company - Subject3",
    "SubjectAuthorized": "authorised company - SubjectAuthorized"
}

ksefUPOTypeLabels = {
    "UPOSession": "UPO session",
    "UPOInvoice": "UPO invoice"
}

def linux_path(path: str, is_linux=False) -> str:
    if is_linux:
        return path.replace(f"\\", '/')
    else:
        return path

def print_consol(mess: str, file: IO | None = None, is_quiet=False):
    if (not is_quiet):
        print(mess, file=file)

def print_line(is_quiet=False):
    if (not is_quiet):
        print("--------------------------------------------------------------------\n")

def print_app_title(app_name, app_author, is_quiet=False):
    if (not is_quiet):
        print(f"\n{app_name}")
        print(f"{app_author}")
    print_line(is_quiet=is_quiet)

def format_amount(amount) -> str:
    if amount is None:
        return "N/A"
    try:
        return f"{float(amount):.2f}"
    except (ValueError, TypeError):
        return str(amount)

def format_amount_csv(amount) -> str:
    val = format_amount(amount)
    return str(val).replace('.', ',')
    
def create_filename_with_path(filename, path=".\\", is_linux=False):
    filepath = os.path.join(path, f"{filename}")
    filepath = filepath.replace('/', f"\\")
    filepath = filepath.replace(f"\\.\\", f".\\")
    filepath = linux_path(filepath, is_linux)

    return filepath

def create_filename(filename, path=".\\", prefix_filename="ksef", fileextension=".json", is_linux=False):
    str_timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    new_filename = f"{prefix_filename}_{filename}_{str_timestamp}{fileextension}"
    filepath = create_filename_with_path(new_filename, path=path, is_linux=is_linux)

    return filepath

def print_invoices_table(invoices_dict: dict = {}, output_path=".\\", is_quiet=False, is_linux=False):
    tab_output_filename = create_filename("invoices-output-table", path=output_path, prefix_filename="ksef", fileextension=".txt", is_linux=is_linux)  

    if not invoices_dict:
        print_consol("No invoices found", is_quiet=is_quiet)
        return

    with open(tab_output_filename, 'w', encoding='utf-8') as tab_file:
        print_consol("\n" + "=" * 140, is_quiet=is_quiet)
        print_consol(f"{'KSeF subject':<20} {'KSeF number':<45} {'Invoice number':<20} {'Date':<12} {'Sales tax ID (NIP)':<12} {'Gross amount':>15}", is_quiet=is_quiet)
        print_consol("=" * 140, is_quiet=is_quiet)
        tab_file.write("=" * 140 + "\n")
        tab_file.write(f"{'KSeF subject':<20} {'KSeF number':<45} {'Invoice number':<20} {'Date':<12} {'Sales tax ID (NIP)':<12} {'Gross amount':>15}\n")
        tab_file.write("=" * 140 + "\n")

        for inv_dict in invoices_dict:
            invoices = invoices_dict[inv_dict]
            for inv in invoices:
                ksef_subtype = inv_dict
                ksef_num = inv.get('ksefNumber', 'N/A')[:44]
                inv_num = inv.get('invoiceNumber', 'N/A')[:19]
                inv_date = inv.get('issueDate', 'N/A')[:11]

                seller = inv.get('seller', {})
                seller_nip = seller.get('nip', 'N/A') if isinstance(seller, dict) else 'N/A'

                gross = format_amount(inv.get('grossAmount'))

                print_consol(f"{ksef_subtype:<20} {ksef_num:<45} {inv_num:<20} {inv_date:<12} {seller_nip:<12} {gross:>15}", is_quiet=is_quiet)
                tab_file.write(f"{ksef_subtype:<20} {ksef_num:<45} {inv_num:<20} {inv_date:<12} {seller_nip:<12} {gross:>15}\n")

        print_consol("=" * 140, is_quiet=is_quiet)
        print_consol(f"Total: {len(invoices)} invoice(s)", is_quiet=is_quiet)
        tab_file.write("=" * 140 + "\n")
        tab_file.write(f"Total: {len(invoices)} invoice(s)\n")

def print_invoices_csv(invoices_dict: dict = {}, output_path=".\\", output_filename="", output_append=False, xml_sub1_output_path=".\\", xml_sub2_output_path=".\\", xml_sub3_output_path=".\\", xml_subauth_output_path=".\\", is_quiet=False, is_linux=False):
    if (output_filename == ""):
        csv_output_filename = create_filename("invoices-output-csv", path=output_path, prefix_filename="ksef", fileextension=".csv", is_linux=is_linux)
    else:
        csv_output_filename = create_filename_with_path(output_filename, path=output_path, is_linux=is_linux)

    if not invoices_dict:
        print_consol("No invoices found", is_quiet=is_quiet)
        return

    invoices_dict_count = 0
    if ('Subject1' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject1'])
    if ('Subject2' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject2'])
    if ('Subject3' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject3'])
    if ('SubjectAuthorized' in invoices_dict):
        invoices_dict_count += len(invoices_dict['SubjectAuthorized'])

    if invoices_dict_count > 0:
        write_method = 'w'
        if output_append:
            if os.path.exists(csv_output_filename):
                write_method = 'a'

        with open(csv_output_filename, write_method, encoding='windows-1250') as csv_file:
            if write_method == 'w':
                csv_header = f"\"ksefSubjectType\";\"ksefNumber\";\"formSystemCode\";\"formSchemaVersion\";\"formValue\";\"invoiceNumber\";\"invoiceIssueDate\";\"invoiceInvoicingDate\";\"invoiceCurrency\";\"invoiceType\";\"invoicingMode\";\"invoiceHash\";\"sellerNIP\";\"sellerName\";\"buyerIdType\";\"buyerIdValue\";\"buyerName\";\"netAmount\";\"vatAmount\";\"grossAmount\";\"qrCode\";\"fileName\"" 
                print_consol(csv_header, is_quiet=is_quiet)
                csv_file.write(csv_header + "\n")

            for inv_dict in invoices_dict:
                invoices = invoices_dict[inv_dict]
                for inv in invoices:
                    ksef_subtype = inv_dict
                    ksef_num = inv.get('ksefNumber', 'N/A')[:44]

                    if ksef_subtype == "Subject1":
                        xml_path = xml_sub1_output_path
                    elif ksef_subtype == "Subject2":
                        xml_path = xml_sub2_output_path
                    elif ksef_subtype == "Subject3":
                        xml_path = xml_sub3_output_path
                    elif ksef_subtype == "SubjectAuthorized":
                        xml_path = xml_subauth_output_path
                    
                    xml_output_dir = xml_path
                    xml_output_dir = str(xml_output_dir).replace('/', f"\\")
                    xml_output_dir = xml_output_dir.replace(f"\\.\\", f".\\")

                    form_code = inv.get('formCode', {})
                    form_scode = form_code.get('systemCode', 'N/A') if isinstance(form_code, dict) else 'N/A'
                    form_ver = form_code.get('schemaVersion', 'N/A') if isinstance(form_code, dict) else 'N/A'
                    form_val = form_code.get('value', 'N/A') if isinstance(form_code, dict) else 'N/A'

                    inv_num = inv.get('invoiceNumber', 'N/A')[:19]
                    inv_date = str(inv.get('issueDate', 'N/A')[:10])
                    inv_date2 = str(inv.get('invoicingDate', 'N/A')[:10])
                    inv_curr = inv.get('currency', 'N/A')
                    inv_type = inv.get('invoiceType', 'N/A')
                    inv_mode = inv.get('invoicingMode', 'N/A')
                    inv_hash = inv.get('invoiceHash', 'N/A')

                    seller = inv.get('seller', {})
                    seller_nip = seller.get('nip', 'N/A') if isinstance(seller, dict) else 'N/A'
                    seller_name = seller.get('name', 'N/A') if isinstance(seller, dict) else 'N/A'

                    buyer = inv.get('buyer', {})
                    buyer_id = buyer.get('identifier', {})
                    buyer_val = buyer_id.get('value', 'N/A') if isinstance(buyer_id, dict) else 'N/A'
                    buyer_type = buyer_id.get('type', 'N/A') if isinstance(buyer_id, dict) else 'N/A'
                    buyer_name = buyer.get('name', 'N/A') if isinstance(buyer, dict) else 'N/A'

                    gross = format_amount_csv(inv.get('grossAmount'))
                    net = format_amount_csv(inv.get('netAmount'))
                    vat = format_amount_csv(inv.get('vatAmount'))

                    ksef_num_spl = ksef_num.split('-')
                    qrCodeData = inv_date
                    qrCodeData = qrCodeData[8:10]  + "-" + qrCodeData[5:7]  + "-" + qrCodeData[0:4]
                    grHash = str(inv_hash).split('=')[0]
                    grHash = grHash.replace('+', '-')
                    grHash = grHash.replace('/', '_')
                    qrCode = 'https://qr.ksef.mf.gov.pl/invoice/' + ksef_num_spl[0] + '/' + qrCodeData + '/' + grHash
                    fileName = f"{ksef_num}.xml"
                    fileName= fileName.replace('/', '_').replace(f"\\", '_')
                    fileName = create_filename_with_path(fileName, path=xml_output_dir, is_linux=is_linux)
        
                    csv_record = ""
                    csv_record = csv_record + f"\"{ksef_subtype}\";\"{ksef_num}\";\"{form_scode}\";\"{form_ver}\";\"{form_val}\";\"{inv_num}\";\"{inv_date}\";\"{inv_date2}\";\"{inv_curr}\";\"{inv_type}\";\"{inv_mode}\";\"{inv_hash}\";\"{seller_nip}\";\"{seller_name}\";\"{buyer_type}\";\"{buyer_val}\";\"{buyer_name}\";\"{net}\";\"{vat}\";\"{gross}\";\"{qrCode}\";\"{fileName}\""
                
                    print_consol(csv_record.strip(), is_quiet=is_quiet)
                    csv_file.write(csv_record.strip() + "\n")
    else:
        print_consol("No new invoices found", is_quiet=is_quiet)

def print_invoices_json(invoices_dict: dict = {}, output_path=".\\", output_filename="", output_append=False, xml_sub1_output_path=".\\", xml_sub2_output_path=".\\", xml_sub3_output_path=".\\", xml_subauth_output_path=".\\", is_quiet=False, is_linux=False):
    if (output_filename == ""):
        json_output_filename = create_filename("invoices-output-json", path=output_path, prefix_filename="ksef", fileextension=".json", is_linux=is_linux)  
    else:
        json_output_filename = create_filename_with_path(output_filename, path=output_path, is_linux=is_linux)

    if not invoices_dict:
        print_consol("No invoices found", is_quiet=is_quiet)
        return
    
    invoices_dict_count = 0
    if ('Subject1' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject1'])
    if ('Subject2' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject2'])
    if ('Subject3' in invoices_dict):
        invoices_dict_count += len(invoices_dict['Subject3'])
    if ('SubjectAuthorized' in invoices_dict):
        invoices_dict_count += len(invoices_dict['SubjectAuthorized'])

    _invoices = {}
    for subject_type, invoices in invoices_dict.items():
        _invoices[subject_type] = invoices.copy()

    if invoices_dict_count > 0:
        json_data = {}
        
        if output_append:
            if os.path.exists(json_output_filename):
                with open(json_output_filename, 'r', encoding='utf-8') as json_file_read:
                    json_data = json.load(json_file_read)

        for inv_sub in invoices_dict:
            inv = invoices_dict[inv_sub]
            inv_rec_num = 0
            for inv_rec in inv:
                if inv_sub == "Subject1":
                    xml_path = xml_sub1_output_path
                elif inv_sub == "Subject2":
                    xml_path = xml_sub2_output_path
                elif inv_sub == "Subject3":
                    xml_path = xml_sub3_output_path
                elif inv_sub == "SubjectAuthorized":
                    xml_path = xml_subauth_output_path
                xml_output_dir = xml_path
                xml_output_dir = str(xml_output_dir).replace('/', f"\\")
                xml_output_dir = xml_output_dir.replace(f"\\.\\", f".\\")
                
                inv_date = str(inv_rec.get('issueDate', 'N/A')[:10])
                ksef_num = inv_rec.get('ksefNumber', 'N/A')[:44]
                inv_hash = inv_rec.get('invoiceHash', 'N/A')
                ksef_num_spl = ksef_num.split('-')
                qrCodeData = inv_date
                qrCodeData = qrCodeData[8:10]  + "-" + qrCodeData[5:7]  + "-" + qrCodeData[0:4]
                grHash = str(inv_hash).split('=')[0]
                grHash = grHash.replace('+', '-')
                grHash = grHash.replace('/', '_')
                qrCode = 'https://qr.ksef.mf.gov.pl/invoice/' + ksef_num_spl[0] + '/' + qrCodeData + '/' + grHash
                fileName = f"{ksef_num}.xml"
                fileName= fileName.replace('/', '_').replace(f"\\", '_')
                fileName = create_filename_with_path(fileName, path=xml_output_dir, is_linux=is_linux)

                _invoices[inv_sub][inv_rec_num].update({"qrCode": qrCode})
                _invoices[inv_sub][inv_rec_num].update({"fileName": fileName})
                inv_rec_num += 1

        if "Subject1" in _invoices:
            if "Subject1" in json_data:
                json_data["Subject1"].extend(_invoices["Subject1"])
            else:
                json_data.update({f"Subject1": _invoices['Subject1']})

        if "Subject2" in _invoices:
            if "Subject2" in json_data:
                json_data["Subject2"].extend(_invoices["Subject2"])
            else:
                json_data.update({f"Subject2": _invoices['Subject2']})

        if "Subject3" in _invoices:
            if "Subject3" in json_data:
                json_data["Subject3"].extend(_invoices["Subject3"])
            else:
                json_data.update({f"Subject3": _invoices['Subject3']})

        if "SubjectAuthorized" in _invoices:
            if "SubjectAuthorized" in json_data:
                json_data["SubjectAuthorized"].extend(_invoices["SubjectAuthorized"])
            else:
                json_data.update({f"SubjectAuthorized": _invoices['SubjectAuthorized']})

        with open(json_output_filename, 'w', encoding='utf-8') as json_file:
            json.dump(json_data, json_file, ensure_ascii=False, indent=4)
    else:
        print_consol("No new invoices found", is_quiet=is_quiet)

    print_consol(json.dumps(_invoices, indent=4, ensure_ascii=False, default=str), is_quiet=is_quiet)

def print_sessions_json(sessionsData, output_path, output_filename, output_append, xml_upo_output_path, is_quiet, is_linux):
    if (output_filename == ""):
        json_output_filename = create_filename("sessions-output-json", path=output_path, prefix_filename="ksef-upo", fileextension=".json", is_linux=is_linux)  
    else:
        json_output_filename = create_filename_with_path(output_filename, path=output_path, is_linux=is_linux)

    if not sessionsData:
        print_consol("No UPO sessions found", is_quiet=is_quiet)
        return

    json_data = {}
    
    if output_append:
        if os.path.exists(json_output_filename):
            with open(json_output_filename, 'r', encoding='utf-8') as json_file_read:
                json_data = json.load(json_file_read)

    for subject_type, upo in sessionsData.items():
        if subject_type in json_data:
            json_data[subject_type].extend(upo)
        else:
            json_data.update({f"{subject_type}": upo})

    with open(json_output_filename, 'w', encoding='utf-8') as json_file:
        json.dump(json_data, json_file, ensure_ascii=False, indent=4)
    
    print_consol("", is_quiet=is_quiet)
    print_consol(json.dumps(json_data, indent=4, ensure_ascii=False, default=str), is_quiet=is_quiet)
    print_consol("", is_quiet=is_quiet)
        
def print_sessions_csv(sessionsData, output_path, output_filename, output_append, xml_upo_output_path, is_quiet, is_linux):
    if (output_filename == ""):
        csv_output_filename = create_filename("sessions-output-csv", path=output_path, prefix_filename="ksef-upo", fileextension=".csv", is_linux=is_linux)  
    else:
        csv_output_filename = create_filename_with_path(output_filename, path=output_path, is_linux=is_linux)

    if not sessionsData:
        print_consol("No UPO sessions found", is_quiet=is_quiet)
        return

    write_method = 'w'
    if output_append:
        if os.path.exists(csv_output_filename):
            write_method = 'a'

    with open(csv_output_filename, write_method, encoding='windows-1250') as csv_file:
        print_consol("", is_quiet=is_quiet)
        
        if write_method == 'w':
            csv_header = f"\"SessionSubjectType\";\"SessionRefNum\";\"SessionStatusRefNum\";\"SessionInvoicesRefNum\";\"SessionInvoicesKsefNum\";\"SessionInvoicesInvNum\";\"SessionDateCreation\";\"SessionDateUpdated\";\"SessionInvoicesCount\";\"SessionInvoicesSuccessfulCount\";\"SessionStatusUri\";\"SessionStatusUriExpiration\";\"SessionInvoicesInvHash\";\"SessionInvoicesIssueDate\";\"SessionInvoicesInvoicingDate\";\"SessionInvoicesUri\";\"SessionInvoicesUriExpiration\";\"SessionInvoicesMode\"" 
            print_consol(csv_header, is_quiet=is_quiet)
            csv_file.write(csv_header + "\n")

        for subject_type, upo in sessionsData.items():
            upo_type = upo.get('SessionSubjectType', 'N/A')
            upo_type_str = ksefUPOTypeLabels[upo_type]
            session_ref_num = upo.get('SessionRefNum', 'N/A')
            session_status_ref_num = upo.get('SessionStatusRefNum', 'N/A')
            session_invoices_ref_num = upo.get('SessionInvoicesRefNum', 'N/A')
            session_invoices_ksef_num = upo.get('SessionInvoicesKsefNum', 'N/A')
            session_invoices_inv_num = upo.get('SessionInvoicesInvNum', 'N/A')
            session_invoices_inv_hash = upo.get('SessionInvoicesInvHash', 'N/A')
            session_invoices_issue_date = upo.get('SessionInvoicesIssueDate', 'N/A')
            session_invoices_invoicing_date = upo.get('SessionInvoicesInvoicingDate', 'N/A')
            session_invoices_count = upo.get('SessionInvoicesCount', 'N/A')
            session_invoices_successful_count = upo.get('SessionInvoicesSuccessfulCount', 'N/A')
            session_invoices_uri = upo.get('SessionInvoicesUri', 'N/A')
            session_invoices_uri_expiration = upo.get('SessionInvoicesUriExpiration', 'N/A')
            session_invoices_mode = upo.get('SessionInvoicesMode', 'N/A')
            session_date_creation = upo.get('SessionDateCreation', 'N/A')
            session_date_updated = upo.get('SessionDateUpdated', 'N/A')
            session_status_uri = upo.get('SessionStatusUri', 'N/A')
            session_status_uri_expiration = upo.get('SessionStatusUriExpiration', 'N/A')

            csv_record = f"\"{upo_type_str}\";\"{session_ref_num}\";\"{session_status_ref_num}\";\"{session_invoices_ref_num}\";\"{session_invoices_ksef_num}\";\"{session_invoices_inv_num}\";\"{session_date_creation}\";\"{session_date_updated}\";\"{session_invoices_count}\";\"{session_invoices_successful_count}\";\"{session_status_uri}\";\"{session_status_uri_expiration}\";\"{session_invoices_inv_hash}\";\"{session_invoices_issue_date}\";\"{session_invoices_invoicing_date}\";\"{session_invoices_uri}\";\"{session_invoices_uri_expiration}\";\"{session_invoices_mode}\""
            csv_file.write(csv_record + "\n")
            print_consol(csv_record.strip(), is_quiet=is_quiet)
        
        print_consol("", is_quiet=is_quiet)

def print_sessions_table(sessionsData, output_path, is_quiet, is_linux):
    tab_output_filename = create_filename("sessions-output-table", path=output_path, prefix_filename="ksef-upo", fileextension=".txt", is_linux=is_linux)  

    if not sessionsData:
        print_consol("No UPO sessions found", is_quiet=is_quiet)
        return

    with open(tab_output_filename, 'w', encoding='utf-8') as tab_file:
        print_consol("\n" + "=" * 170, is_quiet=is_quiet)
        print_consol(f"{'UPO Type':<15} {'Session Reference Number':<40} {'Session Invoice Reference Number':<40} {'Invoice KSeF Number':<40} {'Count Invoices':<15} {'Invoice Mode':<10}", is_quiet=is_quiet)
        print_consol("=" * 170, is_quiet=is_quiet)
        tab_file.write("=" * 170 + "\n")
        tab_file.write(f"{'UPO Type':<15} {'Session Reference Number':<40} {'Session Invoice Reference Number':<40} {'Invoice KSeF Number':<40} {'Count Invoices':<15} {'Invoice Mode':<10}\n")
        tab_file.write("=" * 170 + "\n")

        for subject_type, upo in sessionsData.items():
            upo_type = upo.get('SessionSubjectType', 'N/A')
            upo_type_str = ksefUPOTypeLabels[upo_type]
            session_ref_num = upo.get('SessionRefNum', 'N/A')
            session_invoices_ref_num = upo.get('SessionInvoicesRefNum', 'N/A')
            session_invoices_ksef_num = upo.get('SessionInvoicesKsefNum', 'N/A')
            session_invoices_count = upo.get('SessionInvoicesCount', 'N/A')
            session_invoices_count_success = upo.get('SessionInvoicesSuccessfulCount', 'N/A')
            if session_invoices_count_success != 'N/A' and session_invoices_count != 'N/A':
                session_invoices_count = f"{session_invoices_count_success}/{session_invoices_count}"
            session_invoices_mode = upo.get('SessionInvoicesMode', 'N/A')

            print_consol(f"{upo_type_str:<15} {session_ref_num:<40} {session_invoices_ref_num:<40} {session_invoices_ksef_num:<40} {session_invoices_count:<15} {session_invoices_mode:<10}", is_quiet=is_quiet)
            tab_file.write(f"{upo_type_str:<15} {session_ref_num:<40} {session_invoices_ref_num:<40} {session_invoices_ksef_num:<40} {session_invoices_count:<15} {session_invoices_mode:<10}\n")

        print_consol("=" * 170, is_quiet=is_quiet)
        tab_file.write("=" * 170 + "\n")
        print_consol("", is_quiet=is_quiet)
        
def ksef_InvoicesCheckState(state_dir = ".\\", xml_sub1_output_dir = ".\\", xml_sub2_output_dir = ".\\", xml_sub3_output_dir = ".\\", xml_subauth_output_dir = ".\\", invoices_dict: dict = {}, is_quiet=False, is_save=True, is_linux=False) -> dict:

    state_file_path = create_filename_with_path('ksef_state.json', path=state_dir, is_linux=is_linux)

    _invoices_dict = {}
    for subject_type, invoices in invoices_dict.items():
        _invoices_dict[subject_type] = invoices.copy()

    try:
        with open(state_file_path, 'r', encoding='utf-8') as state_file:
            state_data = json.load(state_file)
        print_consol(f"KSeF state loaded from: {state_file_path}", is_quiet=is_quiet)
    except FileNotFoundError:
        if is_save:
            print_consol(f"No existing KSeF state found at: {state_file_path}. A new state file will be created at: {state_file_path}", is_quiet=is_quiet)
        state_data = {}

    for subject_type, invoices in invoices_dict.items():
        for invoice in invoices:
            ksef_number = invoice.get('ksefNumber')
            if ksef_number:
                ksef_idx = f"{subject_type}_{ksef_number}"
                if ksef_idx in state_data:
                    invHash = invoice['invoiceHash']
                    stateInvHash = state_data[ksef_idx].get('Hash')
                    idx = _invoices_dict[subject_type].index(invoice)
                    if (invHash == stateInvHash) and (idx >= 0):
                        del _invoices_dict[subject_type][idx]
                else:
                    ksef_action = "InvoiceList"
                    if subject_type == "Subject1":
                        xml_output_dir = xml_sub1_output_dir
                    elif subject_type == "Subject2":
                        xml_output_dir = xml_sub2_output_dir
                    elif subject_type == "Subject3":
                        xml_output_dir = xml_sub3_output_dir
                    elif subject_type == "SubjectAuthorized":
                        xml_output_dir = xml_subauth_output_dir
                    safe_name = ksef_number.replace('/', '_').replace(f"\\", '_')
                    xmlfilepath = create_filename_with_path(f"{safe_name}.xml", path=xml_output_dir, is_linux=is_linux)

                    state_ksef = {
                        "ksefAction": ksef_action, 
                        "ksefNumber": ksef_number, 
                        "SubjectType": subject_type, 
                        "Hash": invoice['invoiceHash'], 
                        "IssueDate": invoice['issueDate'],
                        "invoicingDate": invoice['invoicingDate'], 
                        "acquisitionDate": invoice['acquisitionDate'],
                        "permanentStorageDate": invoice['permanentStorageDate'],
                        "invoicingMode": invoice['invoicingMode'],
                        "xmlFilePath": xmlfilepath
                    }
                    
                    state_data.update({ksef_idx: state_ksef})

    if is_save:
        os.makedirs(state_dir, exist_ok=True)
        with open(state_file_path, 'w', encoding='utf-8') as state_file:
            json.dump(state_data, state_file, ensure_ascii=False, indent=4)
        print_consol(f"KSeF state saved to: {state_file_path}", is_quiet=is_quiet)

    return _invoices_dict

def ksef_UPOCheckState(state_dir = ".\\", xml_upo_output_dir = ".\\", upo_dict: dict = {}, is_quiet=False, is_save=True, is_linux=False) -> dict:

    state_file_path = create_filename_with_path('ksef_state.json', path=state_dir, is_linux=is_linux)

    _upo_dict = {}
    for subject_type, upos in upo_dict.items():
        _upo_dict[subject_type] = upos.copy()

    try:
        with open(state_file_path, 'r', encoding='utf-8') as state_file:
            state_data = json.load(state_file)
        print_consol(f"KSeF state loaded from: {state_file_path}", is_quiet=is_quiet)
    except FileNotFoundError:
        if is_save:
            print_consol(f"No existing KSeF state found at: {state_file_path}. A new state file will be created at: {state_file_path}", is_quiet=is_quiet)
        state_data = {}

    for subject_type, upo in upo_dict.items():
        if subject_type:
            if subject_type in state_data:
                del _upo_dict[subject_type]
            else:
                ksef_action = "SessionHistory"
                ksef_subject_type = upo['SessionSubjectType']
                xml_output_dir = xml_upo_output_dir
                safe_name = subject_type.replace('/', '_').replace(f"\\", '_')
                xmlfilepath = create_filename_with_path(f"{safe_name}.xml", path=xml_output_dir, is_linux=is_linux)

                if ksef_subject_type == "UPOSession":
                    ksef_ref_session_id = upo['SessionRefNum']
                    ksef_ref_session_status_id = upo['SessionStatusRefNum']

                    state_ksef = {
                        "ksefAction": ksef_action, 
                        "ksefReferenceSessionNumber": ksef_ref_session_id, 
                        "ksefReferenceSessionStatusNumber": ksef_ref_session_status_id, 
                        "SubjectType": ksef_subject_type, 
                        "xmlFilePath": xmlfilepath
                    }
                elif ksef_subject_type == "UPOInvoice":
                    ksef_ref_session_id = upo['SessionRefNum']
                    ksef_ref_session_invoice_id = upo['SessionInvoicesRefNum']
                    ksef_invoice_id = upo['SessionInvoicesKsefNum']

                    state_ksef = {
                        "ksefAction": ksef_action, 
                        "ksefReferenceSessionNumber": ksef_ref_session_id, 
                        "ksefReferenceInvoicesNumber": ksef_ref_session_invoice_id,
                        "ksefInvoicesNumber": ksef_invoice_id, 
                        "SubjectType": ksef_subject_type, 
                        "ksefInvoicesHash": upo['SessionInvoicesInvHash'], 
                        "ksefInvoicesIssueDate": upo['SessionInvoicesIssueDate'], 
                        "xmlFilePath": xmlfilepath
                    }
                
                state_data.update({subject_type: state_ksef})

    if is_save:
        os.makedirs(state_dir, exist_ok=True)
        with open(state_file_path, 'w', encoding='utf-8') as state_file:
            json.dump(state_data, state_file, ensure_ascii=False, indent=4)
        print_consol(f"KSeF state saved to: {state_file_path}", is_quiet=is_quiet)

    return _upo_dict
