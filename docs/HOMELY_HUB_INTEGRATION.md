# Modular Integration Guide for Homely Hub

The Express security middleware in `backend/` is decoupled from the demo routes so it can be integrated directly into an existing MERN application such as **Homely Hub**.

## Integration Steps

1. **Install/import the security module** from `backend/src/index.js`:
   ```js
   const {
     extractUserFromJwt,
     createSecurityMiddleware,
     createSecurityRouter,
   } = require('../path/to/ML-API-Security/backend/src');
   ```

2. **Connect MongoDB** (shares your existing Mongoose connection or `MONGODB_URI`) and initialize default security rules:
   ```js
   const { getSecurityConfig } = require('../path/to/ML-API-Security/backend/src');
   await getSecurityConfig();
   ```

3. **Attach the middleware before Homely Hub routes**:
   ```js
   app.use(extractUserFromJwt);

   // Protect Homely Hub REST APIs
   app.use('/api/v1', createSecurityMiddleware({
     skipPaths: ['/api/v1/health'],
   }));
   app.use('/api/v1', homelyHubRouter);

   // Mount admin monitoring endpoints (protected by admin JWT role)
   app.use('/api/security', createSecurityRouter());
   ```

4. **Configure Sensitive Endpoints**:
   Update `sensitiveEndpoints` via `PUT /api/security/config` (or the dashboard UI) to include Homely Hub's sensitive routes (e.g., `/api/v1/users/profile`, `/api/v1/bookings`, `/api/v1/payments`, `/api/v1/listings/create`).

5. **Run the FastAPI ML Service**:
   Start `ml-service` (`uvicorn app.main:app --port 8000`). If the ML service is temporarily unreachable, Homely Hub continues enforcing all conventional rules and risk scoring without interruption.
