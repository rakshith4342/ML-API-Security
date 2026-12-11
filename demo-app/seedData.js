const { bcrypt } = require('./lib/deps');
const DemoUser = require('./models/DemoUser');
const Property = require('./models/Property');
const Booking = require('./models/Booking');
const env = require('../backend/src/config/env');

const SAMPLE_PROPERTIES = [
  { propertyCode: 'prop_101', title: 'Lakeside Glass Villa', city: 'Bengaluru', address: '12 Ulsoor Lake Rd', pricePerNight: 145, maxGuests: 6, bedrooms: 3, amenities: ['WiFi', 'Pool', 'Lake View', 'Kitchen'], rating: 4.9 },
  { propertyCode: 'prop_102', title: 'Cozy Indiranagar Loft', city: 'Bengaluru', address: '88 100ft Rd, Indiranagar', pricePerNight: 75, maxGuests: 2, bedrooms: 1, amenities: ['WiFi', 'Workspace', 'AC'], rating: 4.7 },
  { propertyCode: 'prop_103', title: 'Sea Breeze Heritage Home', city: 'Goa', address: '42 Candolim Beach Ln', pricePerNight: 180, maxGuests: 8, bedrooms: 4, amenities: ['WiFi', 'Beach Access', 'Pool', 'Parking'], rating: 4.8 },
  { propertyCode: 'prop_104', title: 'Hilltop Coffee Estate Cottage', city: 'Coorg', address: '7 Madikeri Ridge', pricePerNight: 110, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'Fireplace', 'Breakfast'], rating: 4.85 },
  { propertyCode: 'prop_105', title: 'Minimalist Bandra Studio', city: 'Mumbai', address: '19 Pali Hill', pricePerNight: 95, maxGuests: 2, bedrooms: 1, amenities: ['WiFi', 'AC', 'Gym'], rating: 4.6 },
  { propertyCode: 'prop_106', title: 'Backwater Houseboat Retreat', city: 'Kochi', address: '3 Fort Kochi Jetty', pricePerNight: 130, maxGuests: 4, bedrooms: 2, amenities: ['Breakfast', 'AC', 'Waterfront'], rating: 4.75 },
  { propertyCode: 'prop_107', title: 'Pink City Courtyard Haveli', city: 'Jaipur', address: '54 Amer Rd', pricePerNight: 160, maxGuests: 6, bedrooms: 3, amenities: ['WiFi', 'Rooftop', 'AC', 'Courtyard'], rating: 4.9 },
  { propertyCode: 'prop_108', title: 'Tech Park Executive Suite', city: 'Hyderabad', address: '21 HITEC City', pricePerNight: 85, maxGuests: 3, bedrooms: 1, amenities: ['WiFi', 'Workspace', 'Parking'], rating: 4.5 },
  { propertyCode: 'prop_109', title: 'Misty Tea Garden Bungalow', city: 'Munnar', address: '11 Devikulam Rd', pricePerNight: 120, maxGuests: 5, bedrooms: 2, amenities: ['WiFi', 'Garden', 'Fireplace'], rating: 4.8 },
  { propertyCode: 'prop_110', title: 'Marina Promenade Apartment', city: 'Chennai', address: '65 Besant Nagar', pricePerNight: 90, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'Sea View', 'AC'], rating: 4.65 },
  { propertyCode: 'prop_111', title: 'Alpine Cedar Cabin', city: 'Manali', address: '9 Old Manali Trail', pricePerNight: 105, maxGuests: 4, bedrooms: 2, amenities: ['Heater', 'Mountain View', 'WiFi'], rating: 4.82 },
  { propertyCode: 'prop_112', title: 'Garden City Penthouse', city: 'Bengaluru', address: '33 Koramangala 4th Block', pricePerNight: 155, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'Terrace', 'Gym', 'AC'], rating: 4.88 },
  { propertyCode: 'prop_113', title: 'Royal Udaipur Lakefront Suite', city: 'Udaipur', address: '18 Pichola Ghat', pricePerNight: 195, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'Lake View', 'Breakfast'], rating: 4.95 },
  { propertyCode: 'prop_114', title: 'Modern Koramangala Townhouse', city: 'Bengaluru', address: '71 80ft Rd', pricePerNight: 115, maxGuests: 5, bedrooms: 3, amenities: ['WiFi', 'Kitchen', 'Parking'], rating: 4.7 },
  { propertyCode: 'prop_115', title: 'Quiet Pondy French Villa', city: 'Puducherry', address: '5 White Town Blvd', pricePerNight: 140, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'AC', 'Bicycle'], rating: 4.84 },
  { propertyCode: 'prop_116', title: 'Rishikesh Riverside Sanctuary', city: 'Rishikesh', address: '14 Laxman Jhula Rd', pricePerNight: 98, maxGuests: 3, bedrooms: 2, amenities: ['WiFi', 'River View', 'Yoga Deck'], rating: 4.78 },
  { propertyCode: 'prop_117', title: 'Shimla Pinewood Chalet', city: 'Shimla', address: '22 Mall Ridge', pricePerNight: 135, maxGuests: 5, bedrooms: 3, amenities: ['Heater', 'Fireplace', 'WiFi'], rating: 4.81 },
  { propertyCode: 'prop_118', title: 'Alleppey Lagoon Cottage', city: 'Alleppey', address: '8 Punnamada Bank', pricePerNight: 112, maxGuests: 4, bedrooms: 2, amenities: ['Waterfront', 'Breakfast', 'AC'], rating: 4.76 },
  { propertyCode: 'prop_119', title: 'Ooty Botanical Manor', city: 'Ooty', address: '31 Doddabetta Ln', pricePerNight: 125, maxGuests: 6, bedrooms: 3, amenities: ['Garden', 'Fireplace', 'WiFi'], rating: 4.83 },
  { propertyCode: 'prop_120', title: 'Jodhpur Blue Heritage Loft', city: 'Jodhpur', address: '9 Clock Tower St', pricePerNight: 108, maxGuests: 4, bedrooms: 2, amenities: ['Rooftop', 'AC', 'WiFi'], rating: 4.79 },
  { propertyCode: 'prop_121', title: 'Varkala Cliffside Bungalow', city: 'Varkala', address: '16 North Cliff', pricePerNight: 128, maxGuests: 4, bedrooms: 2, amenities: ['Sea View', 'WiFi', 'Hammock'], rating: 4.86 },
  { propertyCode: 'prop_122', title: 'Lonavala Valley Retreat', city: 'Lonavala', address: '44 Tiger Point Rd', pricePerNight: 165, maxGuests: 6, bedrooms: 3, amenities: ['Pool', 'WiFi', 'Parking'], rating: 4.74 },
  { propertyCode: 'prop_123', title: 'Darjeeling Tea Ridge Suite', city: 'Darjeeling', address: '6 Observatory Hill', pricePerNight: 118, maxGuests: 3, bedrooms: 2, amenities: ['Mountain View', 'Heater', 'Tea Bar'], rating: 4.89 },
  { propertyCode: 'prop_124', title: 'Hampi Stone Courtyard Stay', city: 'Hampi', address: '19 Virupaksha Path', pricePerNight: 82, maxGuests: 3, bedrooms: 1, amenities: ['Courtyard', 'WiFi', 'Bicycle'], rating: 4.68 },
  { propertyCode: 'prop_125', title: 'Andaman Coral Beach Villa', city: 'Havelock', address: '2 Radhanagar Rd', pricePerNight: 210, maxGuests: 4, bedrooms: 2, amenities: ['Beach Access', 'AC', 'Snorkel Gear'], rating: 4.94 },
  { propertyCode: 'prop_126', title: 'Pune Koregaon Park Studio', city: 'Pune', address: '29 Lane 7, KP', pricePerNight: 88, maxGuests: 2, bedrooms: 1, amenities: ['WiFi', 'Workspace', 'AC'], rating: 4.67 },
  { propertyCode: 'prop_127', title: 'Mysuru Palace View Home', city: 'Mysuru', address: '15 Gokulam Main Rd', pricePerNight: 92, maxGuests: 4, bedrooms: 2, amenities: ['WiFi', 'Kitchen', 'Parking'], rating: 4.72 },
  { propertyCode: 'prop_128', title: 'Shillong Cloudcrest Cabin', city: 'Shillong', address: '10 Laitumkhrah', pricePerNight: 102, maxGuests: 4, bedrooms: 2, amenities: ['Heater', 'WiFi', 'Balcony'], rating: 4.8 },
  { propertyCode: 'prop_129', title: 'Kovalam Palm Grove Villa', city: 'Kovalam', address: '27 Lighthouse Rd', pricePerNight: 148, maxGuests: 5, bedrooms: 3, amenities: ['Pool', 'Beach Access', 'AC'], rating: 4.85 },
  { propertyCode: 'prop_130', title: 'Nainital Lakefront Cottage', city: 'Nainital', address: '39 Ayarpatta Rd', pricePerNight: 122, maxGuests: 4, bedrooms: 2, amenities: ['Lake View', 'Fireplace', 'WiFi'], rating: 4.77 },
];

async function seedDemoDatabase() {
  const adminHash = await bcrypt.hash(env.adminPassword, 10);
  const userHash = await bcrypt.hash(env.demoUserPassword, 10);

  const accounts = [
    { name: 'Security Admin', email: env.adminEmail, passwordHash: adminHash, role: 'admin', city: 'Bengaluru' },
    { name: 'Alice Normal', email: 'alice@homelyhub.test', passwordHash: userHash, role: 'user', city: 'Bengaluru' },
    { name: 'Bob Traveler', email: 'bob@homelyhub.test', passwordHash: userHash, role: 'user', city: 'Mumbai' },
    { name: 'Charlie Host', email: 'charlie@homelyhub.test', passwordHash: userHash, role: 'host', city: 'Goa' },
    { name: 'Diana Guest', email: 'diana@homelyhub.test', passwordHash: userHash, role: 'user', city: 'Jaipur' },
  ];

  const userMap = {};
  for (const acc of accounts) {
    const user = await DemoUser.findOneAndUpdate(
      { email: acc.email },
      { $setOnInsert: acc },
      { new: true, upsert: true }
    );
    userMap[acc.email] = user;
  }

  const hostId = String(userMap['charlie@homelyhub.test']._id);
  for (const prop of SAMPLE_PROPERTIES) {
    await Property.findOneAndUpdate(
      { propertyCode: prop.propertyCode },
      { $setOnInsert: { ...prop, hostId } },
      { new: true, upsert: true }
    );
  }

  // Seed initial sample bookings for Alice and Bob so profile/booking checks work immediately
  const aliceId = String(userMap['alice@homelyhub.test']._id);
  const bobId = String(userMap['bob@homelyhub.test']._id);

  const existingBookings = await Booking.countDocuments({});
  if (existingBookings === 0) {
    await Booking.create([
      {
        bookingCode: 'book_101',
        userId: aliceId,
        propertyId: 'prop_101',
        propertyTitle: 'Lakeside Glass Villa',
        checkIn: new Date(Date.now() + 7 * 86400000),
        checkOut: new Date(Date.now() + 10 * 86400000),
        guests: 2,
        totalAmount: 435,
        status: 'confirmed',
      },
      {
        bookingCode: 'book_102',
        userId: bobId,
        propertyId: 'prop_103',
        propertyTitle: 'Sea Breeze Heritage Home',
        checkIn: new Date(Date.now() + 14 * 86400000),
        checkOut: new Date(Date.now() + 16 * 86400000),
        guests: 4,
        totalAmount: 360,
        status: 'confirmed',
      },
    ]);
  }

  return { usersCount: accounts.length, propertiesCount: SAMPLE_PROPERTIES.length };
}

module.exports = {
  seedDemoDatabase,
  SAMPLE_PROPERTIES,
};
