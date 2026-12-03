/**
 * Security keys as a second factor (docs/16 C28): laravel/passkeys sends `{ options }` as JSON with base64url
 * binaries and expects `{ credential }` back in the same encoding.
 */
type Json = Record<string, unknown>;

const toBytes = (value: string): ArrayBuffer => {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)).buffer;
};
const toBase64Url = (buffer: ArrayBuffer): string =>
    btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const decodeCredentials = (list: unknown) =>
    Array.isArray(list) ? list.map((c: Json) => ({ ...c, id: toBytes(String(c.id)) })) : undefined;

export const webAuthnSupported = (): boolean => typeof window !== 'undefined' && 'PublicKeyCredential' in window && !!navigator.credentials;

/** `navigator.credentials.create` from the server's registration options; returns the `credential` for `/webauthn/register`. */
export async function createCredential(options: Json): Promise<Json> {
    const user = options.user as Json;
    const credential = (await navigator.credentials.create({
        publicKey: {
            ...options,
            challenge: toBytes(String(options.challenge)),
            user: { ...user, id: toBytes(String(user.id)) },
            excludeCredentials: decodeCredentials(options.excludeCredentials),
        } as unknown as PublicKeyCredentialCreationOptions,
    })) as PublicKeyCredential | null;
    if (!credential) throw new Error('cancelled');
    const response = credential.response as AuthenticatorAttestationResponse;

    return {
        id: credential.id,
        rawId: toBase64Url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: toBase64Url(response.clientDataJSON),
            attestationObject: toBase64Url(response.attestationObject),
            transports: response.getTransports?.() ?? [],
        },
    };
}

/** `navigator.credentials.get` from the server's verification options; returns the `credential` for the challenge. */
export async function getAssertion(options: Json): Promise<Json> {
    const credential = (await navigator.credentials.get({
        publicKey: {
            ...options,
            challenge: toBytes(String(options.challenge)),
            allowCredentials: decodeCredentials(options.allowCredentials),
        } as unknown as PublicKeyCredentialRequestOptions,
    })) as PublicKeyCredential | null;
    if (!credential) throw new Error('cancelled');
    const response = credential.response as AuthenticatorAssertionResponse;

    return {
        id: credential.id,
        rawId: toBase64Url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: toBase64Url(response.clientDataJSON),
            authenticatorData: toBase64Url(response.authenticatorData),
            signature: toBase64Url(response.signature),
            // Omitted when the authenticator returns none (non-discoverable keys).
            ...(response.userHandle ? { userHandle: toBase64Url(response.userHandle) } : {}),
        },
    };
}
