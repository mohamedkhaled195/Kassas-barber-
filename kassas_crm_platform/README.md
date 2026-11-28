# Kassas Barber CRM & Loyalty Platform

A full-stack Arabic RTL web application for the salon:
- Customer accounts and sign-in (password hashes with bcrypt).
- Customer loyalty card and visit history, available across devices via the server database.
- One-time QR visit tokens: customer generates a 60-second QR; authenticated staff scan and record the visit.
- Admin/staff dashboard: customer search, visit history, metrics, manual visit entry.
- Configurable loyalty threshold and reminder interval.
- Marketing consent flag; scheduled reminder SMS via Twilio only for customers who opted in.
- Message log and staff account creation (admin only).

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env`.
3. Set `ADMIN_EMAIL`, `ADMIN_PASSWORD`, and a long random `SESSION_SECRET`.
4. In this folder run:
   ```bash
   npm install
   npm start
   ```
5. Open `http://localhost:3000`.

Admin login uses the email/phone and password in `.env`. Customers register from the public website.

## QR workflow
1. Customer logs in from their phone and opens "كارت الولاء".
2. Customer taps "إنشاء QR للزيارة". The QR is short-lived (60 seconds) and one-time.
3. Staff logs into the dashboard, opens "تسجيل زيارة QR", and scans the customer's code.
4. The server verifies and consumes the token, then records the visit. Reuse/expired tokens are rejected.
5. Duplicate visits for the same customer within three hours are rejected.

## SMS reminders
Actual sending is disabled until Twilio credentials are added:
- `TWILIO_ACCOUNT_SID`
- `TWILIO_AUTH_TOKEN`
- `TWILIO_FROM`

Phone numbers must be in international format (for Egypt, e.g. +20...). The scheduler checks every hour. It only sends to customers who explicitly opted in, and only after the configured inactivity period. Confirm local telecom, consent, privacy and provider requirements before enabling production messaging. Twilio SMS is used here; WhatsApp Business requires a separate approved WhatsApp Business API integration and templates.

## Deploy
A `render.yaml` is included for a Render Docker deployment with a persistent disk mounted at `/var/data`. Set the required environment variables in the hosting dashboard. A public HTTPS URL is required for camera access and secure cookies.

## Important production checklist
- Replace all demo/admin credentials and use a long random session secret.
- Enable HTTPS and backups of `/var/data/kassas.sqlite`.
- Add privacy policy, terms, data retention and customer data export/deletion workflows.
- Confirm the owner controls the business listing and has rights to reuse the Google Maps photos.
- Verify the supplied photo URLs. The first image URL was confirmed from the place link; the remaining photo URLs are retained from the previous prototype. If any image does not load, upload the original Google Maps photos to `public/images/` and update `MAP_PHOTOS` in `public/index.html`.
- Confirm shop address, contact number, services, reward policy and prices before publishing.
- Configure a verified SMS sender and test opt-in/opt-out handling before enabling reminders.
- Use a managed database for larger scale or multiple instances; SQLite is intended for a small single-instance salon deployment.

## Current limits
- This is a deployable application codebase, not a website already published to a public domain.
- No hosting account, domain, Twilio account or business credentials have been connected from this chat.
- The current reward threshold defaults to 8 visits and can be changed in Settings.
