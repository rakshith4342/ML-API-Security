const { express, bcrypt, mongoose, z, uuidv4 } = require('../lib/deps');
const DemoUser = require('../models/DemoUser');
const Property = require('../models/Property');
const Booking = require('../models/Booking');
const { requireAuth, issueJwtToken } = require('../../backend/src/middleware/auth');

const registerSchema = z.object({
  name: z.string().min(2).max(80),
  email: z.string().email(),
  password: z.string().min(6).max(128),
  city: z.string().max(60).optional(),
  phone: z.string().max(25).optional(),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

const profileUpdateSchema = z.object({
  name: z.string().min(2).max(80).optional(),
  city: z.string().max(60).optional(),
  phone: z.string().max(25).optional(),
});

const createBookingSchema = z.object({
  propertyId: z.string().min(1),
  checkIn: z.string().min(4),
  checkOut: z.string().min(4),
  guests: z.number().int().min(1).max(20),
});

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function createDemoRouter() {
  const router = express.Router();

  // 1. User Registration
  router.post('/auth/register', async (req, res) => {
    try {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid registration input', details: parsed.error.issues });
      }
      const { name, email, password, city, phone } = parsed.data;
      const existing = await DemoUser.findOne({ email: email.toLowerCase() });
      if (existing) {
        return res.status(409).json({ error: 'Email already registered' });
      }

      const passwordHash = await bcrypt.hash(password, 10);
      const user = await DemoUser.create({
        name,
        email: email.toLowerCase(),
        passwordHash,
        role: 'user',
        city: city || '',
        phone: phone || '',
      });

      const { token, sessionId } = issueJwtToken({
        userId: String(user._id),
        email: user.email,
        role: user.role,
      });

      return res.status(201).json({
        user: {
          id: String(user._id),
          name: user.name,
          email: user.email,
          role: user.role,
          city: user.city,
        },
        token,
        sessionId,
      });
    } catch (err) {
      return res.status(500).json({ error: 'Registration failed', detail: err.message });
    }
  });

  // 2. User Login
  router.post('/auth/login', async (req, res) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid login payload' });
      }
      const { email, password } = parsed.data;
      const user = await DemoUser.findOne({ email: email.toLowerCase() });
      if (!user) {
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      const valid = await bcrypt.compare(password, user.passwordHash);
      if (!valid) {
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      const { token, sessionId } = issueJwtToken({
        userId: String(user._id),
        email: user.email,
        role: user.role,
      });

      return res.json({
        user: {
          id: String(user._id),
          name: user.name,
          email: user.email,
          role: user.role,
          city: user.city,
        },
        token,
        sessionId,
      });
    } catch (err) {
      return res.status(500).json({ error: 'Login failed', detail: err.message });
    }
  });

  // 3. User Profile (Protected)
  router.get('/profile', requireAuth, async (req, res) => {
    try {
      const user = await DemoUser.findById(req.user.userId).select('-passwordHash').lean();
      if (!user) {
        return res.status(404).json({ error: 'User profile not found' });
      }
      return res.json({ profile: user });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to load profile', detail: err.message });
    }
  });

  router.put('/profile', requireAuth, async (req, res) => {
    try {
      const parsed = profileUpdateSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid profile update', details: parsed.error.issues });
      }
      const updated = await DemoUser.findByIdAndUpdate(
        req.user.userId,
        { $set: parsed.data },
        { new: true }
      )
        .select('-passwordHash')
        .lean();

      if (!updated) {
        return res.status(404).json({ error: 'User not found' });
      }
      return res.json({ profile: updated });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to update profile', detail: err.message });
    }
  });

  // 4. Property Searching (must precede /properties/:id)
  router.get('/properties/search', async (req, res) => {
    try {
      const filter = { available: true };
      if (req.query.city) {
        filter.city = new RegExp(escapeRegex(String(req.query.city).trim()), 'i');
      }
      if (req.query.maxPrice) {
        const maxPrice = Number(req.query.maxPrice);
        if (!Number.isNaN(maxPrice) && maxPrice > 0) {
          filter.pricePerNight = { $lte: maxPrice };
        }
      }
      if (req.query.guests) {
        const guests = Number(req.query.guests);
        if (!Number.isNaN(guests) && guests > 0) {
          filter.maxGuests = { $gte: guests };
        }
      }
      if (req.query.q) {
        const regex = new RegExp(escapeRegex(String(req.query.q).trim()), 'i');
        filter.$or = [{ title: regex }, { city: regex }, { amenities: regex }];
      }

      const properties = await Property.find(filter).sort({ rating: -1 }).lean();
      return res.json({ count: properties.length, properties });
    } catch (err) {
      return res.status(500).json({ error: 'Property search failed', detail: err.message });
    }
  });

  // 5. Property Listing & Single Property Detail
  router.get('/properties', async (req, res) => {
    try {
      const limit = Math.min(50, Math.max(1, Number(req.query.limit || 20)));
      const properties = await Property.find({}).limit(limit).lean();
      return res.json({ count: properties.length, properties });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to list properties', detail: err.message });
    }
  });

  router.get('/properties/:id', async (req, res) => {
    try {
      const idParam = req.params.id;
      const query = mongoose.isValidObjectId(idParam)
        ? { $or: [{ _id: idParam }, { propertyCode: idParam }] }
        : { propertyCode: idParam };
      const property = await Property.findOne(query).lean();
      if (!property) {
        return res.status(404).json({ error: 'Property not found' });
      }
      return res.json({ property });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to load property', detail: err.message });
    }
  });

  // 6. Bookings (Protected)
  router.get('/bookings', requireAuth, async (req, res) => {
    try {
      const filter = req.user.role === 'admin' ? {} : { userId: req.user.userId };
      const bookings = await Booking.find(filter).sort({ createdAt: -1 }).lean();
      return res.json({ count: bookings.length, bookings });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to list bookings', detail: err.message });
    }
  });

  router.get('/bookings/:id', requireAuth, async (req, res) => {
    try {
      const idParam = req.params.id;
      const query = mongoose.isValidObjectId(idParam)
        ? { $or: [{ _id: idParam }, { bookingCode: idParam }] }
        : { bookingCode: idParam };
      const booking = await Booking.findOne(query).lean();
      if (!booking) {
        return res.status(404).json({ error: 'Booking not found' });
      }
      if (booking.userId !== req.user.userId && req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Not authorized to view this booking' });
      }
      return res.json({ booking });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to fetch booking', detail: err.message });
    }
  });

  router.post('/bookings', requireAuth, async (req, res) => {
    try {
      const parsed = createBookingSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid booking data', details: parsed.error.issues });
      }

      const { propertyId, checkIn, checkOut, guests } = parsed.data;
      const propQuery = mongoose.isValidObjectId(propertyId)
        ? { $or: [{ _id: propertyId }, { propertyCode: propertyId }] }
        : { propertyCode: propertyId };

      const property = await Property.findOne(propQuery).lean();
      if (!property) {
        return res.status(404).json({ error: 'Property not found' });
      }
      if (guests > property.maxGuests) {
        return res.status(400).json({ error: `Property allows at most ${property.maxGuests} guests` });
      }

      const checkInDate = new Date(checkIn);
      const checkOutDate = new Date(checkOut);
      if (Number.isNaN(checkInDate.getTime()) || Number.isNaN(checkOutDate.getTime()) || checkOutDate <= checkInDate) {
        return res.status(400).json({ error: 'Invalid check-in / check-out date range' });
      }

      const nights = Math.max(1, Math.ceil((checkOutDate - checkInDate) / 86400000));
      const totalAmount = nights * property.pricePerNight;

      const booking = await Booking.create({
        bookingCode: `book_${uuidv4().slice(0, 8)}`,
        userId: req.user.userId,
        propertyId: property.propertyCode,
        propertyTitle: property.title,
        checkIn: checkInDate,
        checkOut: checkOutDate,
        guests,
        totalAmount,
        status: 'confirmed',
      });

      return res.status(201).json({ booking });
    } catch (err) {
      return res.status(500).json({ error: 'Booking creation failed', detail: err.message });
    }
  });

  // 7. Booking Cancellation (Protected)
  router.post('/bookings/:id/cancel', requireAuth, async (req, res) => {
    try {
      const idParam = req.params.id;
      const query = mongoose.isValidObjectId(idParam)
        ? { $or: [{ _id: idParam }, { bookingCode: idParam }] }
        : { bookingCode: idParam };

      const booking = await Booking.findOne(query);
      if (!booking) {
        return res.status(404).json({ error: 'Booking not found' });
      }
      if (booking.userId !== req.user.userId && req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Not authorized to cancel this booking' });
      }
      if (booking.status === 'cancelled') {
        return res.status(400).json({ error: 'Booking is already cancelled' });
      }

      booking.status = 'cancelled';
      booking.cancelledAt = new Date();
      await booking.save();

      return res.json({ message: 'Booking cancelled successfully', booking });
    } catch (err) {
      return res.status(500).json({ error: 'Booking cancellation failed', detail: err.message });
    }
  });

  return router;
}

module.exports = {
  createDemoRouter,
};
