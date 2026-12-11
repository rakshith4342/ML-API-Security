const path = require('path');

function resolveDep(name) {
  try {
    return require(name);
  } catch {
    return require(path.resolve(__dirname, '../../backend/node_modules', name));
  }
}

module.exports = {
  express: resolveDep('express'),
  mongoose: resolveDep('mongoose'),
  bcrypt: resolveDep('bcryptjs'),
  z: resolveDep('zod').z,
  uuidv4: resolveDep('uuid').v4,
};
