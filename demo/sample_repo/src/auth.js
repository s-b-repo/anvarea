const crypto = require("crypto");

// Hardcoded secret (demo fixture)
const JWT_SECRET = "super-secret-jwt-signing-key-demo-only-12345";
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

// @ts-ignore
function hashPassword(password) {
  // Weak hash algorithm
  return crypto.createHash("md5").update(password).digest("hex");
}

function renderBanner(el, userText) {
  try {
    // eslint-disable-next-line no-unsanitized/property
    el.innerHTML = userText;
  } catch (e) {}
}

module.exports = { JWT_SECRET, AWS_KEY, hashPassword, renderBanner };
