const mongoose = require('mongoose');

const RateLimitCounterSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true, index: true },
    count: { type: Number, required: true, default: 0 },
    windowStart: { type: Date, required: true, default: Date.now },
    expiresAt: { type: Date, required: true, index: { expires: 0 } },
  },
  { versionKey: false }
);

module.exports = mongoose.model('RateLimitCounter', RateLimitCounterSchema);
