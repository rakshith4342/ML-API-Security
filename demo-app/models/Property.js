const { mongoose } = require('../lib/deps');

const PropertySchema = new mongoose.Schema(
  {
    propertyCode: { type: String, required: true, unique: true, index: true },
    title: { type: String, required: true, trim: true },
    city: { type: String, required: true, index: true },
    address: { type: String, required: true },
    pricePerNight: { type: Number, required: true, min: 1 },
    maxGuests: { type: Number, required: true, min: 1 },
    bedrooms: { type: Number, default: 1 },
    amenities: { type: [String], default: [] },
    rating: { type: Number, default: 4.5 },
    available: { type: Boolean, default: true },
    hostId: { type: String, required: true },
  },
  { versionKey: false }
);

module.exports = mongoose.model('Property', PropertySchema);
