const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const generateWebToken = require("../utils/generateWebToken");
const generateRefreshToken = require("../utils/generateRefreshToken");
const generateRandomToken = require("../utils/generateRandomToken");
const sendEmail = require("../config/mailer");

// helper to hash token before storing
const hashToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

// ----- REGISTER -----
exports.register = async (req, res) => {
  try {
    const { name, loginId, email, password, position, role } = req.body;
    if (!name || !loginId || !email || !password) {
      return res.status(400).json({ success: false, message: "Missing fields" });
    }

    const exist = await User.findOne({ $or: [{ email }, { loginId }] });
    if (exist) return res.status(400).json({ success: false, message: "Email or LoginId already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      name,
      loginId,
      email,
      password: hashedPassword,
      position,
      role: role === "admin" ? "admin" : "user",
    });

    // If admin registration with gmail -> send verification link to email to complete profile
    if (user.role === "admin" && email.endsWith("@gmail.com")) {
      const tokenPlain = generateRandomToken();
      const tokenHash = hashToken(tokenPlain);
      user.emailVerifyTokenHash = tokenHash;
      user.emailVerifyTokenExp = Date.now() + 1000 * 60 * 60 * 24; // 24 hours
      await user.save();

      const verifyUrl = `${process.env.FRONTEND_URL}/verify-email/${tokenPlain}?uid=${user._id}`;

      // send email
      const html = `<p>Hello ${user.name},</p>
        <p>Click to verify your admin email and complete profile:</p>
        <a href="${verifyUrl}">${verifyUrl}</a>
        <p>If you didn't request, ignore.</p>`;

      await sendEmail({ to: email, subject: "Verify your admin email", html });

      return res.status(201).json({
        success: true,
        message: "Admin registered. Verification email sent. Please check your Gmail to complete profile.",
      });
    }

    // For normal users, auto generate token (login)
    const token = generateWebToken({ id: user._id });
    const refreshToken = generateRefreshToken({ id: user._id });

    // store hashed refresh token
    user.refreshTokens.push({ tokenHash: hashToken(refreshToken), createdAt: new Date() });
    await user.save();

    // start session
    const deviceInfo = { ip: req.ip, ua: req.get("User-Agent") };
    user.sessions.push({ loginAt: new Date(), deviceInfo });
    await user.save();

    res.status(201).json({
      success: true,
      message: "User registered successfully",
      token,
      refreshToken,
      user: { id: user._id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error", error: err.message });
  }
};

// ----- VERIFY EMAIL (admin) -----
exports.verifyEmail = async (req, res) => {
  try {
    const { token } = req.params; // plain token from link
    const { uid } = req.query;
    if (!token || !uid) return res.status(400).json({ success: false, message: "Invalid request" });

    const tokenHash = hashToken(token);
    const user = await User.findOne({
      _id: uid,
      emailVerifyTokenHash: tokenHash,
      emailVerifyTokenExp: { $gt: Date.now() },
    });

    if (!user) return res.status(400).json({ success: false, message: "Invalid or expired token" });

    user.isEmailVerified = true;
    user.emailVerifyTokenHash = undefined;
    user.emailVerifyTokenExp = undefined;
    await user.save();

    // Redirect or instruct to update profile on frontend
    return res.json({ success: true, message: "Email verified. Please update your profile." });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- LOGIN -----
exports.login = async (req, res) => {
  try {
    const { loginIdOrEmail, password } = req.body;
    if (!loginIdOrEmail || !password) return res.status(400).json({ success: false, message: "Missing credentials" });

    const user = await User.findOne({
      $or: [{ email: loginIdOrEmail }, { loginId: loginIdOrEmail }],
    });
    if (!user) return res.status(404).json({ success: false, message: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ success: false, message: "Incorrect password" });

    // create tokens
    const token = generateWebToken({ id: user._id });
    const refreshToken = generateRefreshToken({ id: user._id });

    // store hashed refresh token
    user.refreshTokens.push({ tokenHash: hashToken(refreshToken), createdAt: new Date() });

    // add session & device
    const deviceInfo = { ip: req.ip, ua: req.get("User-Agent") };
    user.sessions.push({ loginAt: new Date(), deviceInfo });
    // update devices list lastSeen
    const existingDeviceIdx = user.devices.findIndex(d => d.deviceInfo?.ua === deviceInfo.ua);
    if (existingDeviceIdx >= 0) {
      user.devices[existingDeviceIdx].lastSeen = new Date();
      user.devices[existingDeviceIdx].deviceInfo = deviceInfo;
    } else {
      user.devices.push({ deviceInfo, lastSeen: new Date(), allowed: true });
    }

    await user.save();

    res.json({
      success: true,
      token,
      refreshToken,
      user: { id: user._id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- LOGOUT (invalidate last refresh token + mark logout time) -----
exports.logout = async (req, res) => {
  try {
    const { refreshToken } = req.body;
    const authHeader = req.headers.authorization;
    const accessToken = authHeader?.split(" ")[1];

    if (!refreshToken && !accessToken) return res.status(400).json({ success: false, message: "No token provided" });

    let user;
    if (accessToken) {
      const decoded = jwt.decode(accessToken);
      user = await User.findById(decoded?.id);
    } else if (req.user) {
      user = await User.findById(req.user._id);
    }

    if (!user) return res.status(400).json({ success: false, message: "User not found" });

    // remove refreshToken from DB (hashed)
    if (refreshToken) {
      const hashed = hashToken(refreshToken);
      user.refreshTokens = user.refreshTokens.filter(rt => rt.tokenHash !== hashed);
    } else {
      // fallback: clear all refresh tokens for user
      user.refreshTokens = [];
    }

    // mark last session logoutAt + duration
    const lastSession = user.sessions[user.sessions.length - 1];
    if (lastSession && !lastSession.logoutAt) {
      const logoutAt = new Date();
      lastSession.logoutAt = logoutAt;
      lastSession.durationSeconds = Math.floor((logoutAt - new Date(lastSession.loginAt)) / 1000);
    }

    await user.save();

    res.json({ success: true, message: "Logged out" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- REFRESH TOKEN -----
exports.refreshToken = async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(400).json({ success: false, message: "No refresh token provided" });

    // verify refresh token
    let decoded;
    try {
      decoded = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
    } catch {
      return res.status(401).json({ success: false, message: "Invalid refresh token" });
    }

    const user = await User.findById(decoded.id);
    if (!user) return res.status(404).json({ success: false, message: "User not found" });

    const hashed = hashToken(refreshToken);
    const exists = user.refreshTokens.some(rt => rt.tokenHash === hashed);
    if (!exists) return res.status(401).json({ success: false, message: "Refresh token not recognized" });

    // generate new access token (and optionally new refresh token)
    const accessToken = generateWebToken({ id: user._id });

    res.json({ success: true, token: accessToken });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- FORGOT PASSWORD (send reset link) -----
exports.forgotPassword = async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ success: false, message: "Provide email" });

    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ success: false, message: "No user with that email" });

    const tokenPlain = generateRandomToken();
    const tokenHash = hashToken(tokenPlain);

    user.resetPasswordTokenHash = tokenHash;
    user.resetPasswordTokenExp = Date.now() + 1000 * 60 * 60; // 1 hour
    await user.save();

    const resetUrl = `${process.env.FRONTEND_URL}/reset-password/${tokenPlain}?uid=${user._id}`;

    const html = `<p>Hello ${user.name},</p>
      <p>Click the link to reset your password (1 hour):</p>
      <a href="${resetUrl}">${resetUrl}</a>`;

    await sendEmail({ to: user.email, subject: "Reset your password", html });

    res.json({ success: true, message: "Reset link sent to email" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- RESET PASSWORD -----
exports.resetPassword = async (req, res) => {
  try {
    const { token } = req.params;
    const { uid } = req.query;
    const { newPassword } = req.body;
    if (!token || !uid || !newPassword) return res.status(400).json({ success: false, message: "Invalid request" });

    const tokenHash = hashToken(token);
    const user = await User.findOne({
      _id: uid,
      resetPasswordTokenHash: tokenHash,
      resetPasswordTokenExp: { $gt: Date.now() },
    });

    if (!user) return res.status(400).json({ success: false, message: "Invalid or expired token" });

    user.password = await bcrypt.hash(newPassword, 10);
    user.resetPasswordTokenHash = undefined;
    user.resetPasswordTokenExp = undefined;
    await user.save();

    res.json({ success: true, message: "Password reset successful" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- GET PROFILE -----
exports.getProfile = async (req, res) => {
  try {
    const user = await User.findById(req.user._id).select("-password -refreshTokens -resetPasswordTokenHash -emailVerifyTokenHash");
    res.json({ success: true, data: user });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- UPDATE PROFILE -----
exports.updateProfile = async (req, res) => {
  try {
    const updates = req.body;
    const user = await User.findById(req.user._id);

    if (!user) return res.status(404).json({ success: false, message: "User not found" });

    // block updating role/email/loginId by regular users unless you allow
    const protectedFields = ["role", "email", "loginId"];
    protectedFields.forEach(f => delete updates[f]);

    Object.assign(user, updates);
    await user.save();

    res.json({ success: true, message: "Profile updated", data: user });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- ADMIN: GET ALL USERS -----
exports.getAllUsers = async (req, res) => {
  try {
    if (req.user.role !== "admin") return res.status(403).json({ success: false, message: "Forbidden" });
    const users = await User.find().select("-password -refreshTokens");
    res.json({ success: true, data: users });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
};

// ----- DELETE USER -----
exports.deleteUser = async (req, res) => {
  try {
    // admin or self
    const targetId = req.params.id;
    if (req.user.role !== "admin" && req.user._id.toString() !== targetId) {
      return res.status(403).json({ success: false, message: "Forbidden" });
    }
    await User.findByIdAndDelete(targetId);
    res.json({ success: true, message: "User deleted" });
  } catch (err) {
    res.status(500).json({ success: false, message: "Server error" });
  }
};
