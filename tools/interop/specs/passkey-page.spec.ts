// The passkey page (§4.10.1, §4.12) end to end: a client with no Origin, as a
// native app is, takes the page's URL from a webauthn begin's external.url,
// opens it in a browser with its authorization request, a virtual
// authenticator (Chromium's WebAuthn domain) answers the ceremony, the browser
// lands on redirect_uri with code and state, and the client redeems the code
// with its PKCE verifier over the WebSocket for a token that signs in.
//
// With no --public-url the server's origin is the scheme and Host a request
// arrives on, and the page is served where that host is the RP ID
// (localhost) or under it. So the page, `resource` and the WebSocket all use
// localhost; a client on 127.0.0.1 is offered no page.
import { createHash, randomBytes } from 'node:crypto';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

const PORT = process.env.APRON_INTEROP_PORT ?? '18080';
const ORIGIN = `http://localhost:${PORT}`;
// Nothing listens here: the browser's request to it is fulfilled by the test.
const REDIRECT_URI = 'http://127.0.0.1:1/signed-in';
const CLIENT_ID = 'interop.passkey-page';
const DENIED = -32001;

type Frame = { id?: string; method?: string; params?: any; result?: any; error?: { code: number; message: string } };

/** A WebSocket client that sends no Origin, as a native app does. */
class Peer {
	private frames: Frame[] = [];
	private waiters: (() => void)[] = [];
	private next = 0;
	private constructor(private socket: WebSocket) {
		socket.addEventListener('message', (event) => {
			this.frames.push(JSON.parse(String(event.data)));
			for (const wake of this.waiters.splice(0)) wake();
		});
	}

	static async open(): Promise<{ peer: Peer; server: Frame }> {
		const socket = new WebSocket(`ws://localhost:${PORT}/ws`);
		// Listening before the open, so the server frame cannot arrive unheard.
		const peer = new Peer(socket);
		await new Promise<void>((resolve, reject) => {
			socket.addEventListener('open', () => resolve(), { once: true });
			socket.addEventListener('error', () => reject(new Error('WebSocket did not open')), { once: true });
		});
		return { peer, server: await peer.take((frame) => frame.method === 'server') };
	}

	private async take(match: (frame: Frame) => boolean): Promise<Frame> {
		const deadline = Date.now() + 10_000;
		for (;;) {
			const index = this.frames.findIndex(match);
			if (index >= 0) return this.frames.splice(index, 1)[0];
			if (Date.now() > deadline) throw new Error(`no matching frame in ${JSON.stringify(this.frames)}`);
			await new Promise<void>((resolve) => {
				this.waiters.push(resolve);
				setTimeout(resolve, 250);
			});
		}
	}

	async request(method: string, params: object): Promise<Frame> {
		const id = `passkey-page-${++this.next}`;
		this.socket.send(JSON.stringify({ method, id, params }));
		return this.take((frame) => frame.id === id);
	}

	webauthn(action: string, step: string, extra: object = {}): Promise<Frame> {
		return this.request('auth', { scheme: 'webauthn', action, step, ...extra });
	}

	close() {
		this.socket.close();
	}
}

function resultOf(frame: Frame): any {
	expect(frame.error, JSON.stringify(frame)).toBeUndefined();
	return frame.result;
}

/** A client's authorization request (§4.12.2): PKCE with S256 and a state. */
function newClient() {
	const verifier = randomBytes(32).toString('base64url');
	return {
		verifier,
		challenge: createHash('sha256').update(verifier).digest('base64url'),
		state: randomBytes(12).toString('base64url')
	};
}
type Client = ReturnType<typeof newClient>;

/** external.url with the client's parameters added (§4.12.1). */
function pageUrl(externalUrl: string, client: Client): string {
	const url = new URL(externalUrl);
	for (const [key, value] of Object.entries({
		response_type: 'code',
		client_id: CLIENT_ID,
		redirect_uri: REDIRECT_URI,
		code_challenge: client.challenge,
		code_challenge_method: 'S256',
		state: client.state,
		resource: ORIGIN
	})) url.searchParams.set(key, value);
	return url.href;
}

function redeem(client: Client, code: string, verifier = client.verifier) {
	return { code, code_verifier: verifier, redirect_uri: REDIRECT_URI, client_id: CLIENT_ID };
}

async function addAuthenticator(page: Page, context: BrowserContext) {
	const cdp = await context.newCDPSession(page);
	await cdp.send('WebAuthn.enable');
	const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
		protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
		hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true
	} });
	return async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
}

/** Opens the page, presses `button`, and returns the query the browser brought back to redirect_uri. */
async function throughPage(page: Page, url: string, button: string): Promise<URLSearchParams> {
	await page.route(`${REDIRECT_URI}**`, (route) => route.fulfill({ contentType: 'text/plain', body: 'signed in' }));
	await page.goto(url);
	await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
	await page.getByRole('button', { name: button, exact: true }).click();
	// The page, not the request: a later goto would interrupt a redirect still committing.
	await page.waitForURL((url) => url.href.startsWith(`${REDIRECT_URI}?`));
	const back = new URL(page.url());
	expect(`${back.origin}${back.pathname}`).toBe(REDIRECT_URI);
	return back.searchParams;
}

/** The code a page run brought back, after checking it came with the client's state. */
function codeOf(back: URLSearchParams, client: Client): string {
	expect(back.get('state')).toBe(client.state);
	expect(back.get('iss')).toBe(ORIGIN);
	expect(back.get('error')).toBeNull();
	const code = back.get('code');
	expect(code).toBeTruthy();
	return code!;
}

async function signInCode(page: Page): Promise<{ client: Client; code: string }> {
	const { peer, server } = await Peer.open();
	expect(server.params.auth).toContain('webauthn');
	const begun = resultOf(await peer.webauthn('login', 'begin'));
	peer.close();
	expect(begun).toEqual({ external: { url: `${ORIGIN}/passkey?action=login` } });
	const client = newClient();
	const back = await throughPage(page, pageUrl(begun.external.url, client), 'Continue with passkey');
	return { client, code: codeOf(back, client) };
}

/** Creates an account through the page and redeems its code on the connection that began it. */
async function registerThroughPage(page: Page, name: string) {
	const { peer, server } = await Peer.open();
	expect(server.params.signup).toContain('webauthn');
	const begun = resultOf(await peer.webauthn('register', 'begin', { name }));
	expect(begun).toEqual({ external: { url: `${ORIGIN}/passkey?action=register&name=${name}` } });
	const client = newClient();
	const back = await throughPage(page, pageUrl(begun.external.url, client), 'Create passkey');
	const finished = resultOf(await peer.webauthn('register', 'finish', redeem(client, codeOf(back, client))));
	peer.close();
	expect(finished.you.name).toBe(name);
	expect(finished.you.user_id).toMatch(/\S/);
	expect(finished.token).toMatch(/^apron_session_/);
	return { userId: finished.you.user_id as string, token: finished.token as string };
}

async function resume(token: string): Promise<string> {
	const { peer } = await Peer.open();
	const resumed = resultOf(await peer.request('auth', { scheme: 'token', token }));
	peer.close();
	expect(resumed.you.user_id).toMatch(/\S/);
	return resumed.you.user_id;
}

test('creates an account and signs in through the passkey page', async ({ page, context }) => {
	const credentials = await addAuthenticator(page, context);
	const { userId, token } = await registerThroughPage(page, 'Ada');
	expect(await credentials()).toHaveLength(1);
	expect(await resume(token)).toBe(userId);

	const { client, code } = await signInCode(page);
	const { peer } = await Peer.open();
	const signedIn = resultOf(await peer.webauthn('login', 'finish', redeem(client, code)));
	peer.close();
	expect(signedIn.you.user_id).toBe(userId);
	expect(signedIn.you.name).toBe('Ada');
	expect(signedIn.token).toMatch(/^apron_session_/);
	expect(await resume(signedIn.token)).toBe(userId);
});

test('refuses a code redeemed with the wrong verifier, and uses it up', async ({ page, context }) => {
	await addAuthenticator(page, context);
	await registerThroughPage(page, 'Bea');
	const { client, code } = await signInCode(page);
	const { peer } = await Peer.open();
	const wrong = await peer.webauthn('login', 'finish', redeem(client, code, newClient().verifier));
	expect(wrong.error).toEqual({ code: DENIED, message: 'Sign-in code is invalid or expired' });
	const again = await peer.webauthn('login', 'finish', redeem(client, code));
	expect(again.error).toEqual({ code: DENIED, message: 'Sign-in code is invalid or expired' });
	peer.close();
});

test('cancel goes back to the client with access_denied and its state, and no code', async ({ page, context }) => {
	await addAuthenticator(page, context);
	const client = newClient();
	const back = await throughPage(page, pageUrl(`${ORIGIN}/passkey?action=register`, client), 'Cancel');
	expect(back.get('error')).toBe('access_denied');
	expect(back.get('state')).toBe(client.state);
	expect(back.get('iss')).toBe(ORIGIN);
	expect(back.get('code')).toBeNull();
});
