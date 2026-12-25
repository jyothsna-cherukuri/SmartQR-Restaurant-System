# SmartQR Restaurant System

A QR-based restaurant ordering and management application built with Python Flask, SQLite and Bootstrap.

## Account portals

The application has three independent account experiences:

- Customer: `/customer/register` and `/customer/login`
- Staff: `/staff/register` and `/staff/login`
- Manager: `/manager/register` and `/manager/login`

Staff registration creates Staff accounts only. Manager registration is a separate protected flow that checks `MANAGER_SETUP_CODE`. Each signed-in role sees its own workspace and profile sign-out action.

## Run locally (Windows)

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Environment configuration

The project loads its own `.env` file. Before public deployment, change `SECRET_KEY`, `MANAGER_SETUP_CODE` and `STAFF_REGISTRATION_CODE`, and keep `.env` private. Do not commit `.env` or real credentials.


## Features

- QR table menu access and customer ordering
- Separate customer, staff and manager authentication
- Staff order and menu operations
- Manager overview dashboard
- Table-session consolidated bills and payment workflow
- PDF table bill generation
- Hand Cash and offline restaurant UPI QR payment confirmation

See `LOGIN_GUIDE.txt` for the account-by-account instructions.


## Registration and account security

- Customer, Staff and Manager use separate registration and sign-in pages.
- Staff registration requires the private `STAFF_REGISTRATION_CODE`; do not share it publicly. Give it only to approved employees.
- Manager registration requires the private `MANAGER_SETUP_CODE`.
- Registration validates email syntax and checks that the email domain has mail-delivery DNS records. This helps reject malformed addresses and domains that cannot receive email, but it does **not** prove that the person owns the mailbox. Add an email OTP or verification-link service before public production use.
- Copy `.env.example` to `.env` and set private values before running. Never commit `.env` or payment secrets.

### Local setup

```bash
python -m venv .venv
# Windows CMD
.venv\Scripts\activate
# PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

The default local URL is `http://127.0.0.1:5000`.


## Payment workflow: Hand Cash + Offline Restaurant UPI QR

Customers first press **Request Bill**, then select one of two methods: **Hand Cash** or **UPI (Restaurant QR)**. The restaurant's UPI QR is kept and displayed physically by restaurant staff (for example, printed at the counter or in a QR stand). The QR image, UPI ID, and payment gateway are not stored or displayed by this website.

For Hand Cash, staff confirms only after physically receiving the cash. For UPI, the customer scans the restaurant's offline printed QR and pays the exact bill amount; staff checks the successful credit in the restaurant's own UPI/bank app and then confirms it in the staff dashboard. A customer screenshot alone is not proof of payment. The website does not automatically verify UPI payments.


## Security and production deployment

- All state-changing POST/PUT/PATCH/DELETE requests use a session-bound CSRF token.
- Authentication endpoints have a basic per-process attempt throttle. For multi-worker production hosting, replace/use a shared rate-limit backend (for example Redis) because in-memory limits are not shared between workers.
- Login redirects accept only same-origin relative paths.
- Set a long random `SECRET_KEY`, private manager/staff setup codes, and `COOKIE_SECURE=1` when HTTPS is enabled.
- Configure `DATABASE_PATH` to a persistent writable volume path on the hosting provider. The default local database is `smartqr.db` in the project directory. Do not use ephemeral storage for production data.
- Email validation checks syntax and domain mail records only; mailbox ownership is not verified. Configure an SMTP/email OTP provider and verification workflow before treating email addresses as verified. This project does not claim mailbox ownership verification.
- Use a production WSGI server (example: `gunicorn wsgi:app`) rather than Flask's development server in production.

### Production environment variables

Copy `.env.example` to `.env` for local use. On a hosting provider, configure the same values in its environment-variable dashboard. Example additional settings:

```env
DATABASE_PATH=/path/to/persistent/storage/smartqr.db
COOKIE_SECURE=1
HOST=0.0.0.0
PORT=5000
```

The `DATABASE_PATH` value must be changed to the persistent-volume path supplied by your hosting provider; do not copy this example path literally.

### CSRF form submission note
All HTML forms that change application state include an explicit session-bound CSRF field. If a form page was left open for a long time or the app's `SECRET_KEY` was changed/restarted, refresh the page before submitting so the browser receives a current session token.


### Sales reporting
Sales are recorded only when staff confirms a pending cash payment or verifies a UPI payment. The payment confirmation timestamp (`paid_at`) is stored per table session. Staff and manager dashboards show today's total, cash and UPI collections; the manager dashboard also shows recent confirmed payment history.
