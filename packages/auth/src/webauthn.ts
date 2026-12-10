import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type RegistrationResponseJSON,
  type AuthenticationResponseJSON,
} from '@simplewebauthn/server';

export interface WebAuthnConfig {
  rpName: string;
  rpID: string;
  origin: string | string[];
}

export async function createPasskeyRegistrationOptions(
  config: WebAuthnConfig,
  user: { id: string; email: string; displayName: string },
  existingCredentialIds: string[] = [],
) {
  return generateRegistrationOptions({
    rpName: config.rpName,
    rpID: config.rpID,
    userName: user.email,
    userDisplayName: user.displayName,
    userID: Uint8Array.from(Buffer.from(user.id, 'utf8')),
    attestationType: 'none',
    excludeCredentials: existingCredentialIds.map((id) => ({ id })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required',
    },
  });
}

export async function finishPasskeyRegistration(
  config: WebAuthnConfig,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
) {
  return verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: config.origin,
    expectedRPID: config.rpID,
    requireUserVerification: true,
  });
}

export async function createPasskeyAuthOptions(
  config: WebAuthnConfig,
  allowCredentialIds: string[] = [],
) {
  return generateAuthenticationOptions({
    rpID: config.rpID,
    userVerification: 'required',
    allowCredentials: allowCredentialIds.map((id) => ({ id })),
  });
}

export async function finishPasskeyAuth(
  config: WebAuthnConfig,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
  credential: { id: string; publicKey: Uint8Array; counter: number },
) {
  return verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: config.origin,
    expectedRPID: config.rpID,
    requireUserVerification: true,
    credential: {
      id: credential.id,
      publicKey: Uint8Array.from(credential.publicKey),
      counter: credential.counter,
    },
  });
}
