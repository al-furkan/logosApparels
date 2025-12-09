const mongoose = require("mongoose");

const SessionSchema = new mongoose.Schema({
  loginAt: { type: Date, required: true },
  logoutAt: { type: Date },
  durationSeconds: { type: Number }, // computed on logout
  deviceInfo: { type: Object }, // {ip, ua}
});

const DeviceSchema = new mongoose.Schema({
  deviceId: String, // optional client-generated id
  deviceInfo: Object, // {ip, ua}
  lastSeen: Date,
  allowed: { type: Boolean, default: true },
});

const UserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true },
    loginId: { type: String, required: true, unique: true }, // login id (username)
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    profile: {
      phone: String,
      address: String,
      avatar: String,
      bio: String,
      // ... অন্যান্য প্রোফাইল ফিল্ড
    },
    position: String, // অফিস পজিশন
    role: { type: String, enum: ["user", "admin"], default: "user" },

    // email verification
    isEmailVerified: { type: Boolean, default: false },
    emailVerifyTokenHash: String,
    emailVerifyTokenExp: Date,

    // password reset
    resetPasswordTokenHash: String,
    resetPasswordTokenExp: Date,

    // sessions & device access tracking
    sessions: [SessionSchema],
    devices: [DeviceSchema],

    // refresh tokens stored (hashed or full) - store hashed ideally
    refreshTokens: [{ tokenHash: String, createdAt: Date }],
  },
  { timestamps: true }
);

module.exports = mongoose.model("User", UserSchema);
