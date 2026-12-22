require("dotenv").config();

const path = require("path");
const express = require("express");
const mongoose = require("mongoose");
const session = require("express-session");
const MongoStore = require("connect-mongo");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const twilio = require("twilio");

const User = require("./src/models/User");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be set and at least 32 characters long.");
}
if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI is missing. Add it to your .env file.");
}

if (isProduction) app.set("trust proxy", 1);

app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

app.use(session({
  name: "auth.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: process.env.MONGODB_URI,
    collectionName: "sessions",
    ttl: 60 * 60 * 24 * 7
  }),
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { message: "Bahut zyada attempts hue. 15 minute baad dobara try karein." }
});

const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 4,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { message: "OTP requests limit ho gayi. Thodi der baad try karein." }
});

const twilioReady = Boolean(
  process.env.TWILIO_ACCOUNT_SID &&
  process.env.TWILIO_AUTH_TOKEN &&
  process.env.TWILIO_VERIFY_SERVICE_SID
);
const verifyClient = twilioReady
  ? twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN)
  : null;

function normalizeIndianMobile(value) {
  const digits = String(value || "").replace(/\D/g, "");
  if (digits.length === 10) return `+91${digits}`;
  if (digits.length === 12 && digits.startsWith("91")) return `+${digits}`;
  return null;
}

function validUsername(value) {
  return /^[a-zA-Z0-9_]{3,20}$/.test(String(value || ""));
}

function validPassword(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 72;
}

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ message: "Login required hai." });
  }
  next();
}

async function sendOtp(phone) {
  if (!verifyClient) {
    const error = new Error("SMS OTP setup nahi hai. README mein Twilio setup dekhein.");
    error.status = 503;
    throw error;
  }
  return verifyClient.verify.v2
    .services(process.env.TWILIO_VERIFY_SERVICE_SID)
    .verifications.create({ to: phone, channel: "sms" });
}

async function checkOtp(phone, code) {
  if (!verifyClient) {
    const error = new Error("SMS OTP setup nahi hai. README mein Twilio setup dekhein.");
    error.status = 503;
    throw error;
  }
  const result = await verifyClient.verify.v2
    .services(process.env.TWILIO_VERIFY_SERVICE_SID)
    .verificationChecks.create({ to: phone, code: String(code || "").trim() });
  return result.status === "approved";
}

app.use("/api/auth", authLimiter);

// Registration: send SMS OTP
app.post("/api/auth/register/send-otp", otpLimiter, async (req, res) => {
  try {
    const phone = normalizeIndianMobile(req.body.mobile);
    if (!phone) return res.status(400).json({ message: "Valid 10-digit Indian mobile number daalein." });

    const existing = await User.findOne({ phone });
    if (existing) return res.status(409).json({ message: "Is mobile number se account pehle se bana hai." });

    await sendOtp(phone);
    res.json({ message: "OTP bhej diya gaya hai." });
  } catch (error) {
    console.error("Register OTP error:", error.message);
    res.status(error.status || 400).json({ message: error.status ? error.message : "OTP send nahi hua. Number aur SMS setup check karein." });
  }
});

// Registration: verify OTP, then create account
app.post("/api/auth/register/verify", async (req, res) => {
  try {
    const phone = normalizeIndianMobile(req.body.mobile);
    const username = String(req.body.username || "").trim();
    const password = req.body.password;
    const code = String(req.body.code || "").trim();

    if (!phone) return res.status(400).json({ message: "Valid mobile number daalein." });
    if (!validUsername(username)) return res.status(400).json({ message: "Username 3-20 characters ka ho; letters, numbers aur underscore allowed hain." });
    if (!validPassword(password)) return res.status(400).json({ message: "Password kam se kam 8 aur maximum 72 characters ka ho." });
    if (!/^\d{4,10}$/.test(code)) return res.status(400).json({ message: "Valid OTP daalein." });

    const usernameTaken = await User.findOne({ username: username.toLowerCase() });
    if (usernameTaken) return res.status(409).json({ message: "Ye username pehle se use ho raha hai." });
    const phoneTaken = await User.findOne({ phone });
    if (phoneTaken) return res.status(409).json({ message: "Is mobile number se account pehle se bana hai." });

    const approved = await checkOtp(phone, code);
    if (!approved) return res.status(400).json({ message: "OTP galat ya expire ho gaya hai." });

    const passwordHash = await bcrypt.hash(password, 12);
    const user = await User.create({
      phone,
      username: username.toLowerCase(),
      passwordHash,
      phoneVerified: true
    });

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ message: "Session create nahi hua." });
      req.session.userId = user._id.toString();
      req.session.save((saveErr) => {
        if (saveErr) return res.status(500).json({ message: "Login session save nahi hua." });
        res.status(201).json({ message: "Account ban gaya! Welcome.", redirect: "/dashboard.html" });
      });
    });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: "Mobile ya username pehle se registered hai." });
    console.error("Register error:", error.message);
    res.status(error.status || 500).json({ message: error.status ? error.message : "Account create nahi ho saka." });
  }
});

// Login with mobile number and password
app.post("/api/auth/login", async (req, res) => {
  try {
    const phone = normalizeIndianMobile(req.body.mobile);
    const password = req.body.password;
    if (!phone || typeof password !== "string") {
      return res.status(400).json({ message: "Mobile number aur password daalein." });
    }

    const user = await User.findOne({ phone }).select("+passwordHash");
    const matched = user ? await bcrypt.compare(password, user.passwordHash) : false;
    if (!matched) return res.status(401).json({ message: "Mobile number ya password galat hai." });

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ message: "Session create nahi hua." });
      req.session.userId = user._id.toString();
      req.session.save((saveErr) => {
        if (saveErr) return res.status(500).json({ message: "Session save nahi hua." });
        res.json({ message: "Login successful.", redirect: "/dashboard.html" });
      });
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ message: "Login nahi ho saka." });
  }
});

// Forgot password: send OTP only if account exists
app.post("/api/auth/forgot/send-otp", otpLimiter, async (req, res) => {
  try {
    const phone = normalizeIndianMobile(req.body.mobile);
    if (!phone) return res.status(400).json({ message: "Valid 10-digit mobile number daalein." });
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: "Is mobile number se account nahi mila." });
    await sendOtp(phone);
    res.json({ message: "OTP bhej diya gaya hai." });
  } catch (error) {
    console.error("Forgot OTP error:", error.message);
    res.status(error.status || 400).json({ message: error.status ? error.message : "OTP send nahi hua." });
  }
});

// Forgot password: verify OTP and change password
app.post("/api/auth/forgot/reset", async (req, res) => {
  try {
    const phone = normalizeIndianMobile(req.body.mobile);
    const code = String(req.body.code || "").trim();
    const newPassword = req.body.newPassword;

    if (!phone) return res.status(400).json({ message: "Valid mobile number daalein." });
    if (!/^\d{4,10}$/.test(code)) return res.status(400).json({ message: "Valid OTP daalein." });
    if (!validPassword(newPassword)) return res.status(400).json({ message: "New password kam se kam 8 aur maximum 72 characters ka ho." });

    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: "Account nahi mila." });

    const approved = await checkOtp(phone, code);
    if (!approved) return res.status(400).json({ message: "OTP galat ya expire ho gaya hai." });

    user.passwordHash = await bcrypt.hash(newPassword, 12);
    await user.save();

    // Invalidate the current browser session after a password reset.
    req.session.destroy(() => {
      res.json({ message: "Password change ho gaya. Ab naye password se login karein.", redirect: "/" });
    });
  } catch (error) {
    console.error("Password reset error:", error.message);
    res.status(error.status || 500).json({ message: error.status ? error.message : "Password reset nahi ho saka." });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.session.userId).select("username phone phoneVerified createdAt");
    if (!user) {
      req.session.destroy(() => {});
      return res.status(401).json({ message: "Account nahi mila. Dobara login karein." });
    }
    res.json({
      username: user.username,
      mobile: user.phone,
      phoneVerified: user.phoneVerified,
      joined: user.createdAt
    });
  } catch {
    res.status(500).json({ message: "Profile load nahi ho saka." });
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy((error) => {
    if (error) return res.status(500).json({ message: "Logout nahi ho saka." });
    res.clearCookie("auth.sid", { httpOnly: true, sameSite: "lax", secure: isProduction });
    res.json({ message: "Logout successful.", redirect: "/" });
  });
});

app.use(express.static(path.join(__dirname, "public")));

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.use((req, res) => {
  res.status(404).json({ message: "Page nahi mila." });
});

mongoose.connect(process.env.MONGODB_URI)
  .then(() => {
    console.log("MongoDB connected.");
    app.listen(PORT, () => console.log(`Website running at http://localhost:${PORT}`));
  })
  .catch((error) => {
    console.error("MongoDB connection failed:", error.message);
    process.exit(1);
  });
