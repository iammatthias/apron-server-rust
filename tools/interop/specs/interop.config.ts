// The Go suites' config with this repository's own projects added. run.sh
// copies this file and specs/*.spec.ts into the shadow tree beside the Go
// config, after the ports are moved, and always runs Playwright with it.
import { devices } from '@playwright/test';
import base from './playwright.config';

const chromiumExecutablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;

export default {
	...base,
	projects: [
		...(base.projects ?? []),
		{
			// The passkey page (§4.10.1) in a real browser, with Chromium's virtual authenticator.
			name: 'passkey-page',
			testMatch: /passkey-page\.spec\.ts$/,
			use: {
				...devices['Desktop Chrome'],
				...(chromiumExecutablePath ? { launchOptions: { executablePath: chromiumExecutablePath } } : {})
			}
		}
	]
};
