// Let Metro resolve the shared workspace packages (../../packages/*).
const path = require('node:path');
const { getDefaultConfig } = require('expo/metro-config');

const root = path.resolve(__dirname, '../..');
const config = getDefaultConfig(__dirname);
config.watchFolders = [path.join(root, 'packages')];
config.resolver.nodeModulesPaths = [path.join(__dirname, 'node_modules'), path.join(root, 'node_modules')];
// hash-wasm needs WebAssembly, which Hermes lacks; the native Argon2 replaces it (see libs/cryptoSetup.js).
const upstream = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (moduleName === 'hash-wasm') return { type: 'sourceFile', filePath: path.join(__dirname, 'libs/hashWasmStub.js') };
  return (upstream || context.resolveRequest)(context, moduleName, platform);
};
module.exports = config;
