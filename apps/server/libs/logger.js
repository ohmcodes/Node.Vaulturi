import pino from 'pino';

// Secrets must never reach logs. We log no request bodies at all, and redact headers that could
// carry credentials as a second line of defense.
export function createLogger(level = 'info') {
  return pino({
    level,
    redact: {
      paths: ['req.headers.authorization', 'req.headers.cookie', 'headers.authorization', 'headers.cookie', '*.authKey', '*.otp', '*.refreshToken', '*.deploymentToken'],
      censor: '[redacted]',
    },
    base: undefined,
  });
}
