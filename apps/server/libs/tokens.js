// Short-lived access tokens (EdDSA JWT). Bound to a session id + device id; the session row is
// re-checked on every request so revocation is immediate.
import { SignJWT, jwtVerify, importPKCS8, importSPKI } from 'jose';

export async function createTokenService(cfg) {
  const priv = await importPKCS8(cfg.jwtPrivateKeyPem, 'EdDSA');
  const pub = await importSPKI(cfg.jwtPublicKeyPem, 'EdDSA');
  const issuer = 'vaulturi';
  const audience = 'vaulturi-api';

  return {
    async signAccess({ sid, did }) {
      return new SignJWT({ did })
        .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
        .setSubject('owner')
        .setJti(sid)
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime(`${cfg.accessTtlSec}s`)
        .sign(priv);
    },
    async verifyAccess(token) {
      const { payload } = await jwtVerify(token, pub, { issuer, audience, algorithms: ['EdDSA'] });
      return { sid: payload.jti, did: payload.did };
    },
  };
}
