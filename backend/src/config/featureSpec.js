const fs = require('fs');
const path = require('path');

const specPath = path.resolve(__dirname, '../../../ml-service/app/feature_spec.json');

let loadedSpec;
if (fs.existsSync(specPath)) {
  loadedSpec = JSON.parse(fs.readFileSync(specPath, 'utf-8'));
} else {
  loadedSpec = {
    version: '1.0.0',
    window_seconds: 300,
    feature_names: [
      'total_requests',
      'request_frequency',
      'avg_time_between_requests',
      'unique_endpoints',
      'unique_resource_ids',
      'failed_request_count',
      'failed_request_ratio',
      'sensitive_endpoint_frequency',
      'get_to_post_ratio',
      'avg_response_time',
      'repeated_resource_access',
    ],
    sensitive_endpoint_patterns: [
      '/api/demo/profile',
      '/api/demo/bookings',
      '/api/demo/bookings/:id/cancel',
      '/api/demo/auth/login',
      '/api/demo/auth/register',
      '/api/security',
    ],
  };
}

module.exports = loadedSpec;
