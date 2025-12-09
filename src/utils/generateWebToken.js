const jwt = require("jsonwebtoken");

const generateWebToken = (payload) => {
  return jwt.sign(payload, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES || "7d",
  });
};

module.exports = generateWebToken;
