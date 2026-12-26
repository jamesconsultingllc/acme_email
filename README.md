# ACME Email S/MIME Client
ACME Email Client for **EmailReply-00 Challenge** to obtain S/MIME certificates.

The ACME Email S/MIME client is designed to facilitate the ACME Email Challenge for S/MIME certification. It operates in accordance with RFC 8823 *[Extensions to Automatic Certificate Management Environment for End-User S/MIME Certificates](https://datatracker.ietf.org/doc/html/rfc8823 "Extensions to Automatic Certificate Management Environment for End-User S/MIME Certificates")*, an extension to the ACME protocol [[RFC 8555](https://tools.ietf.org/html/rfc8555 "RFC 8555")].

Utilizing the [CASTLE Platform® ACME Server](https://acme.castle.cloud/ "CASTLE Platform® ACME Server"), the ACME Email S/MIME Client can acquire S/MIME certificates through Certbot. These certificates enable the signing of emails, PDFs, DOCX files, etc., ensuring the integrity of the source and authorship. Unlike other platforms that require payment for these certificates, [CASTLE Platform® ACME Server](https://acme.castle.cloud/ "CASTLE Platform® ACME Server") offers them **for free**.

## Motivation
The Let's Encrypt ACME system represents a significant advancement in web security. However, it lacks provisions for extending security measures to email and document signing. While the roadmap of Let's Encrypt remains unclear in this regard, S/MIME certificates seem to be a logical progression.

RFC 8823 outlines the procedure for validating the authenticity of an email, albeit without verifying the identity of the subject behind the email address, only the recipient. Similar to the ACME HTTPS specification, which does not validate the identity of the company behind a domain, the ACME Email S/MIME specification validates the authenticity of a specific email address.

We have implemented the ACME server at [CASTLE Platform®](https://www.castle.cloud/ "CASTLE Platform®"), adhering to and aligning with the specifications for obtaining S/MIME certificates. It's worth noting that [CASTLE Platform® Certification Authority](https://ca.castle.cloud/ "CASTLE Platform® CA") differs from Let's Encrypt, utilizing its own certification authority. Nevertheless, [CASTLE Platform® CA](https://ca.castle.cloud/ "CASTLE Platform® CA") upholds the same standards as other common CAs, ensuring compatibility and extensions. If [CASTLE Platform® CA](https://ca.castle.cloud/ "CASTLE Platform® CA") is trusted, the resulting S/MIME certificate is likely comparable to those obtained through paid CAs.

## Installation
Preferably, set up a Virtual Environment and install the package using the following commands:

```bash
python3 -m venv venv
source venv/bin/activate
pip3 install .
```

These commands will install all necessary dependencies and required packages. Once the virtual environment is activated, you can proceed to use the client `cli.py`.

## Graphical interface
If you prefer not to use the command line, `gui.py` offers the same operations (request, renew and revoke) in your browser.

### Start it with a double-click
The launchers set everything up, run the interface in the background and open it in your browser, already signed in:

- **Windows:** double-click `launch-gui.bat`. Windows asks for administrator approval, because certbot only runs with administrator rights on Windows. Only the background interface runs as administrator, not your browser.
- **macOS:** double-click `launch-gui.command` in Finder.
- **Linux:** run `bash launch-gui.sh` from a terminal.

On Windows, the code that runs as administrator comes from this checkout and from the launcher's Python environment. Keep the checkout in a folder that only you can change, such as one inside your user folder. Anyone who can change the files in it can run their own code as administrator the next time you approve the launcher.

While it runs, an icon in the notification area (Windows), the menu bar (macOS) or the system tray (Linux) opens the interface again or stops it. The **Stop ACME Email** button at the bottom of the page's menu stops it too. Use that button on desktops without a system tray, such as GNOME, which shows tray icons only with an add-on such as the AppIndicator extension. Starting the launcher again while the interface runs just opens it.

### Pin it to the taskbar or Dock
The first run also adds an entry with its own icon, so you need not find the launcher file again:

- **Windows:** "ACME Email S-MIME" in the Start menu. Right-click it to pin it to Start or the taskbar.
- **macOS:** "ACME Email S-MIME" in the Applications folder inside your home folder. Drag it to the Dock to keep it there.
- **Linux:** "ACME Email S/MIME" in the applications menu. Add it to your favourites or panel from there.

The launchers update the entry each time they run, so it keeps pointing at this checkout. If you move the checkout, run the launcher from its new place once.

### Choose the certificate folder
The first time, a folder dialog asks where to keep your certificates and private keys. On Linux without `zenity` or `kdialog`, the terminal asks instead. Pick a private folder that is backed up. The launcher refuses folders inside this checkout, so that keys cannot be committed by accident. It also refuses its own settings folder.

The launcher remembers the folder and asks again only if the folder disappears.

### Change the certificate folder
Go to **Certificate folder** at the bottom of the *Certificates* page. It shows where your certificates are stored. Type a new path or choose **Browse** to open a separate folder picker where available. On Windows, press **Alt+Tab** to switch to the folder picker if it is behind your browser.

Choosing a folder only fills in the path. To switch, choose **Use this folder**:

- With **Copy my certificates and ACME account to the new folder** ticked, the interface copies them, including renewal settings. It then switches to the new folder straight away. The new folder must not already hold certificates. The copy does not depend on the old folder; copying is refused if your certificates link to files outside it. Your current folder is left as it is. Once you have checked the new one, delete the old folder yourself. It still holds copies of your private keys.
- With it unticked, the interface switches to the certificates that are already in that folder.

The launcher uses the new folder from then on. Folder changes are refused while a request, renewal or revocation runs.

You can also choose the folder again from the launcher. Stop the interface first, then run:

- **Windows:** `launch-gui.bat -ChooseFolder`
- **macOS:** `./launch-gui.command --choose-folder`
- **Linux:** `bash launch-gui.sh --choose-folder`

This only changes which folder is used; it does not copy anything.

### The private Python environment
The launchers need Python 3.10 or newer. On Debian and Ubuntu, also install `python3-venv`. The launchers create a private Python environment and install this checkout into it, in:

- **Windows:** `%LOCALAPPDATA%\acme-email`
- **macOS:** `~/Library/Application Support/acme-email`
- **Linux:** `~/.local/share/acme-email`

They reinstall only when the dependencies change. The background interface writes its messages to `logs/gui.log` in your certificate folder. The secret sign-in link is never written to that log.

### Uninstall
Run the launcher with the uninstall option:

- **Windows:** `launch-gui.bat -Uninstall`
- **macOS:** `./launch-gui.command --uninstall`
- **Linux:** `bash launch-gui.sh --uninstall`

After you confirm, it stops the interface and removes the Start menu entry, Applications entry or menu entry, the remembered folder setting and the private Python environment. Your certificate folder and this checkout are kept. Delete them yourself if you no longer need them, after backing up your `.pfx` files.

Nothing is removed while a request, renewal or revocation runs. Nothing is removed either if the settings folder holds private keys or your certificate folder, even through a link.

### Start it by hand

```bash
pip3 install ".[desktop]"   # optional: adds pywebview for a native desktop window
python3 gui.py
```

On Windows, run these from a PowerShell or Command Prompt opened with **Run as administrator**, for the same certbot reason.

Without `pywebview`, or with `--browser`, the interface opens in your default browser instead. It shows the certificates stored in the configuration directory with their expiry. You can download the PKCS12 (`.pfx`) container and the public certificate (`.cer`). It guides you through the challenge for the interactive, IMAP, Thunderbird and Outlook authenticators. The `.pfx` contains your private key, so keep it to yourself. The `.cer` contains only the certificate: send it to people who want to send you encrypted email, or import it into their contact entry.

```plaintext
usage: gui.py [-h] [-c CONFIG_DIR] [-w WORK_DIR] [-l LOGS_DIR] [--ca-dir CA_DIR] [--port PORT] [--browser] [--no-open] [--tray] [--url-file URL_FILE] [--folder-setting FOLDER_SETTING] [--log-file LOG_FILE]
```

`--tray` runs it in the background with the icon described above; it needs `pip3 install ".[tray]"`. `gui.py` uses the same directories as `cli.py` (the current directory by default), so certificates obtained with either one appear in both. Run it from the source checkout, next to `cli.py`. When you start it by hand, a folder chosen under **Certificate folder** on the *Certificates* page applies only until it stops; next time, pass the new folder with `-c`.

The interface is served only on `127.0.0.1` and is reachable only through a secret sign-in link that works once. When you start it by hand it prints a link, and another each time you press Enter; the launchers pass a new one to your browser each time you open the interface. Bookmarking the page works only until the interface stops. It runs the same code as `cli.py` on your computer: private keys, passphrases and mailbox passwords are never sent anywhere other than the mail and ACME servers you configure.

## Certificates for local development
`devcert.py` creates TLS certificates for sites you run on your own computer. It is separate from the S/MIME client and contacts no server: a certificate authority (CA) of your own signs the certificates, so they work for names no public CA accepts, such as `localhost`, `127.0.0.1` or `myapp.test`.

```bash
python3 devcert.py trust                                      # once: create the CA and trust it
python3 devcert.py create localhost 127.0.0.1 ::1 '*.myapp.test'
python3 devcert.py list
```

Each certificate comes as `fullchain.pem` and `key.pem`, and as `cert.pfx`. Running `create` again with the same names, in any order, renews it in place. `untrust` removes the CA from the trust store. The same functions are under *Local development* in the graphical interface, which also adds `localhost` and `127.0.0.1` unless you untick that; `devcert.py` uses exactly the names you give.

On the page, **How to use it** on each certificate shows examples for ASP.NET Core and for React with Vite, with its own paths. For ASP.NET Core, point Kestrel at the files:

```json
{
  "Kestrel": {
    "Certificates": {
      "Default": { "Path": "/path/to/fullchain.pem", "KeyPath": "/path/to/key.pem" }
    }
  }
}
```

Notes:
- **Keep `rootCA-key.pem` private.** Whoever has it can impersonate any site to a computer that trusts the CA. It is stored in a per-user directory (`~/.local/share/acme-email-devca`, `~/Library/Application Support/acme-email-devca` or `%LOCALAPPDATA%\acme-email-devca`), not in the project. To keep it elsewhere, use **Development certificate folder** at the bottom of the *Local development* page: it moves the CA and its certificates, and `devcert.py` finds them there too, through a file named `location` in the per-user directory. Then change the paths in your apps.
- Names other than `localhost` need an entry in the hosts file or a DNS record pointing to your computer. On Windows, tick **Point these names to this computer** in the graphical interface to add them to the hosts file (`127.0.0.1` and `::1`), or use the button on an existing certificate. While they are there, your computer cannot reach a live site with the same name. Only lines between `# ACME Email start` and `# ACME Email end` are changed, and the previous version is kept as `hosts.acme-email.bak` in the same folder, next to an empty `hosts.acme-email.lock`. Deleting the certificate removes its names; uninstalling the program does not, so delete the certificates or use **Remove from hosts file** first. Wildcards cannot be added.
- On Linux, `trust` uses `sudo`. Chrome and Firefox keep their own list there, which is updated if `certutil` (package `libnss3-tools` or `nss-tools`) is installed.
- To use a certificate from a phone, container or WSL, install `rootCA.pem` there as well.

## How to use it
The ACME Email S/MIME client, implemented in `cli.py`, utilizes the Certbot framework for managing ACME protocols. Although the official software lacks support for S/MIME certification, we've devised a workaround by bypassing certain procedures, primarily the Certificate Signature Request (CSR), to adhere to standard specifications.

Here's how to use the client:

```plaintext
usage: cli.py [-h] [-e EMAIL] [-t] [--dry-run] [-n] [-c CONFIG_DIR] [-w WORK_DIR] [-l LOGS_DIR]
              [--server] [--no-verify-ssl] [--agree-tos] [--contact CONTACT]
              [--imap] [--login LOGIN] [--password PASSWORD] [--host HOST] [--port PORT]
              [--ssl] [--smtp-method {STARTTLS,SSL,plain}] [--smtp-login SMTP_LOGIN] [--smtp-password SMTP_PASSWORD]
              [--smtp-host SMTP_HOST] [--smtp-port SMTP_PORT] [--no-passphrase] [--passphrase PASSPHRASE]
              [--usage {digitalSignature,contentCommitment,keyEncipherment,keyAgreement}] [--cert-path CERT_PATH]
              [--reason {unspecified,keycompromise,affiliationchanged,superseded,cessationofoperation}]
              [--key-path KEY_PATH] [--outlook] [--outlook-account OUTLOOK_ACCOUNT] [--tb] [--tb-unsafe]
              [--tb-profile TB_PROFILE] [--tb-bin TB_BIN] [--force] [--cert-name CERT_NAME]
              {cert,revoke,renew}

Requests a S/MIME certificate

positional arguments:
  {cert,revoke,renew}

optional arguments:
  -h, --help            show this help message and exit
  -e EMAIL, --email EMAIL
                        E-mail address to certify. Multiple e-mail addresses are allowed
  -t, --test            Tests the certification from a staging server
  --dry-run             Do not store any file. For testing
  -n, --non-interactive
                        Runs the certification without any user interaction
  -c CONFIG_DIR, --config-dir CONFIG_DIR
                        Configuration directory
  -w WORK_DIR, --work-dir WORK_DIR
                        Working directory
  -l LOGS_DIR, --logs-dir LOGS_DIR
                        Logs directory
  --server              ACME CA Directory Resource URI
  --no-verify-ssl       Disable verification of the ACME or IMAP server's certificate.
  --agree-tos           Accepts Terms of Service
  --contact CONTACT     Contact e-mail for important account notifications
  --imap                Uses IMAP Authenticator for automatic reply
  --login LOGIN         IMAP login
  --password PASSWORD   IMAP password
  --host HOST           IMAP server host
  --port PORT           IMAP server port. If empty, it will be auto-detected
  --ssl                 IMAP SSL connection
  --smtp-method {STARTTLS,SSL,plain}
                        SMTP method {STARTTLS,SSL,plain}
  --smtp-login SMTP_LOGIN
                        SMTP login. If empty, IMAP login will be used
  --smtp-password SMTP_PASSWORD
                        SMTP password. If empty, IMAP password will be used
  --smtp-host SMTP_HOST
                        SMTP server host
  --smtp-port SMTP_PORT
                        SMTP server port. If empty, it will be auto-detected
  --no-passphrase       PKCS12 is stored without passphrase. Use with CAUTION: the PKCS12 contains the private key
  --passphrase PASSPHRASE
                        Passphrase to use for the PKCS12 generation. This passpharse will be used for private key
                        encryption
  --usage {digitalSignature,contentCommitment,keyEncipherment,keyAgreement}
                        Key usage for certificate. Multiple usages can be specified
  --cert-path CERT_PATH
                        Path where certificate is located
  --reason {unspecified,keycompromise,affiliationchanged,superseded,cessationofoperation}
                        Reason of revocation
  --key-path KEY_PATH   Path of private key location
  --outlook             Uses MAPI (Outlook) Authenticator for automatic reply
  --outlook-account OUTLOOK_ACCOUNT
                        Outlook account where the challenge is processed
  --tb                  Uses Thunderbird Authenticator for automatic reply
  --tb-unsafe           Run authenticator disabling security checks. USE WITH CAUTION.
  --tb-profile TB_PROFILE
                        Thunderbird profile where it runs
  --tb-bin TB_BIN       Thunderbird binary/executable path
```

The parameters are a blend of Certbot software and custom ones required for managing the S/MIME certification process. Multiple email addresses can be specified using the `--email` flag, useful for including multiple aliases under the same email account. Note that wildcard entries are not permitted. Additionally, please refer to the rate limits for the number of addresses allowed in a single certificate [here](https://acme.castle.cloud/documentation/rate-limits "Rate Limits").

### Key Usage
The ACME Email protocol allows specifying the key usage of the issued certificate. Currently, four (4) usages are permitted:

- For signing only:
  - `digitalSignature`: This usage is highly recommended as it enables digital signatures in S/MIME certificates for signing.
  - `contentCommitment` (formerly `nonRepudation`): It enables non-repudiation services to guarantee the authenticity of signed data.

- For encryption only:
  - `keyEncipherment`: The public key can be used to encrypt a symmetric key, which is then transferred to the target.
  - `keyAgreement`: The certificate may utilize a key agreement protocol to establish a symmetric key.

The client can specify multiple usages in a single certificate via the `--usage` flag. Use multiple `--usage` flags to indicate multiple usages (e.g., `--usage digitalSignature --usage keyEncipherment`).

If no `--usage` flag is specified, the ACME server will issue a certificate with `digitalSignature`, `contentCommitment`, and `keyEncipherment` by default.

No other extensions are allowed in the CSR. Any CSR with extensions different from `keyUsage` and `subjectAltNames` will be rejected.

If `--key-path` is used for the `cert` command, the new certificate will contain the same public key corresponding to the specified private key. This is useful for renewals with the same public key.

`renew` skips certificates that were revoked in the graphical interface, unless you name one with `--cert-name`. Each certificate is renewed on the server that issued it, unless you pass `--server` or `--test`. The command ends with an error, and a non-zero exit code, when any certificate could not be renewed.

### PKCS#12 certificate

After a successful request, the certificate and private key are packaged into a PKCS#12 (`.p12`/`.pfx`) file. Protect this file with a passphrase; use `--passphrase` to provide one non-interactively.

Older macOS versions may fail to import a PKCS#12 file created with OpenSSL 3.x, sometimes reporting “MAC verification failed” or an incorrect password. If needed, re-export the file with OpenSSL 3.x legacy mode. Use legacy algorithms only when the target requires them:

```bash
openssl pkcs12 -in cert.pfx -out cert.pem
openssl pkcs12 -export -legacy -in cert.pem -out cert-legacy.pfx
```

Replace the filenames as needed. The intermediate PEM contains the private key, so protect it and remove it after conversion.

### Example

#### Using IMAP authenticator
To obtain an S/MIME certificate with the IMAP authenticator, the process is automated, requiring minimal user intervention. Here's an example command:

```bash
python3 cli.py cert --config-dir . --work-dir . --logs-dir . -e address@domain.com --contact contact@anotherdomain.com --imap --login imap_user --password imap_password --host imap.domain.com --ssl --smtp-method STARTTLS --smtp-port smtp_port --smtp-host smtp.domain.com
```

Explanation of parameters:
- `-e address@domain.com`: The email address to certify.
- `--contact contact@anotherdomain.com`: Contact address for receiving notifications related to the account.
- `--imap --login imap_user --password imap_password --host imap.domain.com --ssl`: IMAP settings for authentication. Replace `imap_user`, `imap_password`, and `imap.domain.com` with your IMAP login credentials and server information. SSL is enabled for secure communication.
- `--smtp-method STARTTLS --smtp-port smtp_port --smtp-host smtp.domain.com`: SMTP settings for authentication. Replace `smtp_port` and `smtp.domain.com` with your SMTP port and server information. STARTTLS method is used for secure communication.

Notes:
1. If SMTP credentials are not provided, the IMAP credentials for the SMTP client will be used.
1. Always pass `--smtp-method` with `cli.py`: without it, the mailbox password is sent unencrypted. The graphical interface uses STARTTLS unless you choose otherwise.
2. This authenticator works with "normal" email accounts and does not support OAuth login (e.g., Gmail).
3. The ACME messages are retrieved from the INBOX. Ensure correct spam filtering or pre-filtering rules are in place.
4. If issues arise, consider using the interactive authenticator.

#### Using MAPI/Outlook authenticator
With this authenticator, no login and password are provided in the CLI since it uses Outlook client to manage the account. This authenticator works with OAuth email providers.

To utilize the MAPI authenticator for automatically replying to the ACME Email Challenge without user interaction, follow these steps:

1. Open your Outlook client **with Administrator privileges** (right-click on the Outlook client --> Run as Administrator).
2. Select the Inbox of the account to be challenged. Ensure that the connection with your IMAP provider is properly configured.
3. Execute the client `cli.py` with the `--outlook` and `--outlook-account ACCOUNT` parameters, where `ACCOUNT` is the name of your Outlook account.

For example:

```bash
python cli.py cert -e address@domain.com --outlook --outlook-account MyPersonalAccount
```

Note: Due to limitations in Certbot, Outlook must run with Administrator rights.

#### Using Thunderbird authenticator
This authenticator uses an existing Thunderbird profile, so no account credentials are provided on the CLI. It works with accounts configured through OAuth providers.

To utilize the Thunderbird authenticator for automatically replying to the ACME Email Challenge without user interaction, follow these steps:
1. Open your Thunderbird client.
2. Execute the client `cli.py` with the `--tb` parameter.
3. Use `--tb-unsafe` only if you accept bypassing email validation; it does not fix profile or database access errors.
4. After receiving the ACME challenge, a compose window will open with a plain-text response and the original challenge subject. Click Send and **do not modify any value**.

Keep Thunderbird running with the target profile so it can receive and index the challenge email. On Linux, the default profile root is `~/.thunderbird`; use `--tb-profile` and `--tb-bin` for nonstandard locations. If the profile database is locked, close stale Thunderbird processes. If it remains locked while Thunderbird is running, set `storage.sqlite.exclusiveLock.enabled` to `false` in Thunderbird's Config Editor and restart Thunderbird. When Certbot's default config, work, or log directories are not writable, pass writable paths with `--config-dir`, `--work-dir`, and `--logs-dir`.

For example:


```bash
python cli.py cert -e address@domain.com --tb --tb-unsafe
```

#### Using interactive authenticator
**IMPORTANT: This method is not recommended, as it does not performs any authentication check (such as DKIM or S/MIME). These checks MUST be carried out by the user manually.**

For obtaining an S/MIME certificate with the interactive authenticator, follow these steps:

```bash
python3 cli.py cert --config-dir . --work-dir . --logs-dir . -e address@domain.com --contact contact@anotherdomain.com --usage digitalSignature --usage keyEncipherment
```

Explanation of parameters:
- `-e address@domain.com`: The email address to certify.
- `--contact contact@anotherdomain.com`: Contact address for receiving notifications related to the account.
- `--usage digitalSignature --usage keyEncipherment`: Specifies the key usages for the certificate.

After executing this command, the client will negotiate with [CASTLE Platform® ACME Server](https://acme.castle.cloud/ "CASTLE Platform® ACME Server") to obtain an S/MIME certificate. Here's what you need to do next:

1. An email will be sent to `address@domain.com` with a challenge subject.
2. The subject will have the form of `ACME: <token>`. You need to wait for the token to be received in the email inbox.
3. Copy the **entire** subject (including the `ACME: ` part) and paste it into the client terminal.
4. The client will generate the **challenge response** using the provided token. This response will have the form `-----BEGIN ACME RESPONSE-----...-----END ACME RESPONSE-----`.
5. Copy the response and reply to the ACME email you received. Paste the challenge response in the **top of the message's body** and send it back to the ACME server.

It's crucial to note that your private key is not transmitted to the ACME server or over the internet at any point. The CSR contains your public key, linked to your private key, and the ACME server generates the public certificate based on it, without requiring the private key.

Also, remember that private and public keys are generated automatically, so you don't need to worry about that part of the process.

### Current Features
It sounds like the ACME Email S/MIME client is quite versatile and feature-rich. Here's a summary of its capabilities:

- **Local Private Key Generation**: The client generates the private key locally on the user's system.
- **S/MIME Challenge Support**: Implements the S/MIME challenge as defined in RFC 8823.
- **PKCS12 Certificate Storing**: Stores certificates in PKCS12 format, including the embedded private key.
- **Certificate Revocation**: Supports revocation of certificates.
- **Adjustable RSA Key Bit-length**: Allows customization of the RSA key bit-length, including options like 2048 (default), 4096, etc.
- **Customizable Key Usage**: Users can specify key usages for the certificate, including digitalSignature, keyEncipherment, contentCommitment, and/or keyAgreement.
- **Automation Options**: Supports both fully automated and interactive modes.
- **IMAP and SMTP Support**: Offers support for automated ACME replies via IMAP and SMTP.
- **MAPI/Outlook Support**: Provides support for automated ACME replies using MAPI/Outlook.
- **Thunderbird Support**: Provides support for automated ACME replies using Thunderbird.
- **DKIM and S/MIME Checks**: Performs DKIM and S/MIME checks for message authentication.
- **Multiple Email Addresses**: Can include multiple email addresses in a single certificate.
- **Reusable Private Key**: Allows reuse of private (and public) keys for multiple certificates.
- **Staging ACME Server**: Supports a staging ACME server for testing environments.
- **User Interface Options**: Supports an interactive text UI or can be driven entirely from the command line.
- **Open Source**: Free and open-source software, developed with Python.

Overall, these features make the ACME Email S/MIME client a comprehensive tool for managing S/MIME certificates with various customization and automation options.

## TL;DR (some technical aspects)
# Summary:

Certbot is a powerful software for managing the ACME procedure, but it only supports "dns" Identifier Types in the CSR, which is incompatible with S/MIME certificates requiring "email" Identifier Types. To address this, the client provides a workaround using the `--csr` parameter to accept external CSRs. The client comprises three main modules:

1. **Authenticator Plugin**:
   - **IMAP**: Automatically handles ACME challenge responses by creating dynamic IMAP and SMTP clients.
   - **Interactive**: Requires user intervention for ACME challenge responses, but lacks authentication checks.
2. **Installation Plugin**: Generates PKCS12 containers with private keys and certificates.
3. **Challenges**: Defines the EmailReply-00 challenge specified in RFC 8823.

Additionally, due to Certbot's requirements, the CSR must include both `RFC822Name` and `DNSName` in the Subject Alternative Names. The client's flexibility allows users to customize their code while leveraging Certbot's functionality. If Certbot were to support "email" Identifier Types and ACME S/MIME challenges in the future, this workaround may become unnecessary.

## License:
The code in this repository is licensed under GPLv3.

## About:
The ACME E-mail S/MIME Client and ACME E-mail S/MIME Server are components of the CASTLE Platform®, developed by the Centre Tecnològic de Telecomunicacions de Catalunya (CTTC), a non-profit research institution based in Castelldefels, Spain. CTTC focuses on communication system technologies and geomatics research.

**Maintainer:** Pol Henarejos (pol.henarejos@cttc.es)