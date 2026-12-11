const { mongoose } = require('../lib/deps');

const DemoUserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ['user', 'host', 'admin'], default: 'user' },
    phone: { type: String, default: '' },
    city: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now },
  },
  { versionKey: false }
);

module.exports = mongoose.model('DemoUser', DemoUserSchema);
