# SmartQR Restaurant System – Final handover

This package contains the agreed project scope: QR table menu and ordering, customer accounts, staff order workflow, manager overview, combined table bills, Hand Cash and offline Restaurant UPI QR confirmation, staff notifications, password visibility toggle, and PDF bills.

## Start on Windows (Command Prompt)

```cmd
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
copy .env.example .env
```

Edit `.env` before running. Set a long random `SECRET_KEY`, a private `MANAGER_SETUP_CODE` of at least 16 characters, and your own private staff invitation code. Then run:

```cmd
python app.py
```

Open `http://127.0.0.1:5000`.

## Important behavior

- A new order is saved only after server-side menu item and price validation.
- Staff must confirm an order before kitchen preparation.
- A table bill is combined across orders in that open table session.
- Customer must request the bill before selecting a payment method.
- Hand Cash remains PENDING until staff confirms the cash was physically received.
- UPI (Restaurant QR) remains PENDING until staff verifies the credit in the restaurant UPI/bank app. The restaurant QR is kept offline and is never displayed or uploaded by this website.
- The bill can be closed only when active orders are served/cancelled and payment is marked PAID.
- Notifications include new orders, order status changes, bill requests and payment events.

## Honest deployment boundary

This is a complete student portfolio/demo application, not a certified production POS. Use HTTPS, a production WSGI server, a persistent production database, backups, payment reconciliation and restaurant-specific operational testing before handling real customer transactions. UPI payments are manually verified by restaurant staff; this application does not automatically verify UPI transactions.

## December 2026 update: staff notification ownership and customer contact
- Staff can acknowledge each notification separately. The first staff member to acknowledge it is recorded with their name and timestamp; other staff see who acknowledged it.
- When a notification contains a table number, the first acknowledgement also assigns the currently open table session to that staff member if it has not already been assigned. The open-table list displays the assigned staff member.
- Staff order cards display the registered customer's phone number and email (when available), with tap-to-call, WhatsApp, and email links. Customer contact details are not exposed on public customer pages.
- Existing SQLite databases are upgraded in place when the application starts; new notification and table-assignment columns are added automatically.
