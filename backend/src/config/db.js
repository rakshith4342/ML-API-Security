const path = require('path');
const mongoose = require('mongoose');
const env = require('./env');

let memoryServer = null;

async function connectDatabase(options = {}) {
  if (mongoose.connection.readyState === 1) {
    return { uri: mongoose.connection.host, inMemory: Boolean(memoryServer) };
  }

  const useMemory = options.useInMemory ?? env.useInMemoryDb;
  let uri = options.uri || env.mongodbUri;

  if (useMemory || uri === 'memory://') {
    const { MongoMemoryServer } = require('mongodb-memory-server');
    const downloadDir = path.resolve(__dirname, '../../node_modules/.cache/mongodb-memory-server');
    memoryServer = await MongoMemoryServer.create({
      binary: { downloadDir },
    });
    uri = memoryServer.getUri();
  }

  await mongoose.connect(uri, {
    serverSelectionTimeoutMS: 5000,
  });

  return { uri, inMemory: Boolean(memoryServer) };
}

async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
  if (memoryServer) {
    await memoryServer.stop();
    memoryServer = null;
  }
}

module.exports = {
  connectDatabase,
  disconnectDatabase,
};
