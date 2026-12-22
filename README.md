# Nova Advanced Authentication Website

A beginner-friendly full-stack starter project with:
- Mobile-number registration + SMS OTP verification
- Username and password creation
- Login using mobile number + password
- Forgot password using SMS OTP
- User dashboard and logout
- MongoDB storage
- Password hashing with bcrypt
- Server-side sessions stored in MongoDB
- Basic security headers and rate limits

## 1. Requirements

Install:
- Node.js 18 or newer
- MongoDB local server OR a MongoDB Atlas database
- A Twilio account with a Twilio Verify Service for real SMS OTP

## 2. Install and run

Open a terminal in this project folder:

```bash
npm install
```

Copy `.env.example` to `.env` and fill in the values.

Windows PowerShell:
```powershell
Copy-Item .env.example .env
```

macOS/Linux:
```bash
cp .env.example .env
```

Set `MONGODB_URI` to your local MongoDB URL or Atlas connection string.
Set `SESSION_SECRET` to a long random secret (at least 32 characters).

For real SMS OTP, fill:
- `TWILIO_ACCOUNT_SID`
- `TWILIO_AUTH_TOKEN`
- `TWILIO_VERIFY_SERVICE_SID`

Then run:
```bash
npm run dev
```

Open:
http://localhost:3000

## 3. Twilio Verify setup

1. Create/sign in to a Twilio account.
2. Create a Verify Service.
3. Copy Account SID, Auth Token and Verify Service SID into `.env`.
4. Confirm your account and destination-number permissions according to Twilio's current requirements.

SMS costs, trial restrictions, country permissions and account verification are controlled by Twilio. This project does not send real SMS until valid Twilio credentials are configured.

## 4. Database

MongoDB database name: `advanced_auth`
Collection: `users`

Each user record stores:
- `phone`: verified mobile number in +91 format
- `username`: lowercase username
- `passwordHash`: bcrypt hash, never the plain password
- `phoneVerified`: verification status
- timestamps

Sessions are stored in MongoDB's `sessions` collection.

## 5. Pages and files

- `public/index.html` — Login page
- `public/register.html` — Registration page
- `public/forgot.html` — Forgot password page
- `public/dashboard.html` — User dashboard
- `public/css/style.css` — All page styling
- `public/js/common.js` — Shared API and UI helpers
- `public/js/login.js` — Login logic
- `public/js/register.js` — Registration logic
- `public/js/forgot.js` — Password reset logic
- `public/js/dashboard.js` — Dashboard and logout logic
- `src/models/User.js` — MongoDB user schema
- `server.js` — Backend API and server

## 6. Important security notes

- Do not upload `.env` to GitHub.
- Use HTTPS in production.
- Use a unique, strong `SESSION_SECRET`.
- Keep Node.js packages updated.
- Add CSRF protection and production monitoring before handling real users or sensitive data.
- Review privacy, consent, data-retention and applicable legal requirements before launch.
- Never store plain-text passwords or expose database credentials in frontend JavaScript.

This is a learning starter project, not a production security audit.
