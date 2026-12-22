export type LiveSurfaceSeverity = 'high' | 'medium' | 'low';

export type LiveSurfaceCategory =
  | 'broken_link'
  | 'content_rendering'
  | 'cli_snippet'
  | 'csp_security';

export interface LiveSurfaceFinding {
  id: string;
  surface: string;
  url: string;
  targetUrl?: string;
  httpStatus?: number;
  severity: LiveSurfaceSeverity;
  category: LiveSurfaceCategory;
  title: string;
  observedBehavior: string;
  evidence: string[];
  impact: string;
  recommendedFix: string;
  verifiedAt: string;
}

export const LIVE_AUDIT_METADATA = {
  auditedProperties: [
    'https://metorial.com/docs/compare/self-hosting',
    'https://metorial.com/careers',
    'https://meteor.computer/careers',
    'https://metorial.com/integrations/github',
    'https://id.metorial.com/signup'
  ],
  methodology: 'Live browser navigation, HTTP status capture, DOM text inspection, and console/CSP telemetry',
  totalFindings: 5
} as const;

export const LIVE_SURFACE_FINDINGS: LiveSurfaceFinding[] = [
  {
    id: 'live-01-self-hosting-repo-404',
    surface: 'metorial.com/docs',
    url: 'https://metorial.com/docs/compare/self-hosting',
    targetUrl: 'https://github.com/metorial/metorial-platform',
    httpStatus: 404,
    severity: 'high',
    category: 'broken_link',
    title: 'Self-Hosting comparison links to non-existent GitHub repo metorial/metorial-platform',
    observedBehavior:
      'The official Self-Hosting documentation page directs operators evaluating self-hosted Metorial deployments to github.com/metorial/metorial-platform, which returns HTTP 404 Not Found.',
    evidence: [
      'Source page: https://metorial.com/docs/compare/self-hosting',
      'Outbound link href: https://github.com/metorial/metorial-platform',
      'Observed GitHub response: HTTP 404 ("This is not the web page you are looking for")'
    ],
    impact:
      'Enterprise and self-hosting evaluators hit a dead link immediately when attempting to inspect deployment manifests or self-hosted source repositories.',
    recommendedFix:
      'Update the self-hosting documentation links to point to the active public repositories (such as github.com/metorial/outpost or github.com/metorial/metorial) or publish the intended self-hosting bootstrap repository.',
    verifiedAt: '2026-12-21'
  },
  {
    id: 'live-02-careers-pages-404',
    surface: 'metorial.com & meteor.computer',
    url: 'https://metorial.com/careers',
    targetUrl: 'https://meteor.computer/careers',
    httpStatus: 404,
    severity: 'medium',
    category: 'broken_link',
    title: 'Primary Careers routes return HTTP 404 across metorial.com and meteor.computer',
    observedBehavior:
      'Navigating to metorial.com/careers and meteor.computer/careers both serve 404 Not Found pages instead of an active job board or redirect.',
    evidence: [
      'GET https://metorial.com/careers -> HTTP 404',
      'GET https://meteor.computer/careers -> HTTP 404'
    ],
    impact:
      'Inbound engineering candidates navigating directly or via cached navigation links encounter dead pages on both brand domains.',
    recommendedFix:
      'Configure a permanent redirect (301/308) from /careers on both domains to the live ATS/jobs listing or restore the careers landing page.',
    verifiedAt: '2026-12-21'
  },
  {
    id: 'live-03-github-integration-jumpstart-slug',
    surface: 'metorial.com/integrations',
    url: 'https://metorial.com/integrations/github',
    targetUrl: 'https://platform.metorial.com/jumpstart?path=%2Fdeploy%3Fprovider_id%3Dgithubgithub-f9mgfx',
    severity: 'medium',
    category: 'broken_link',
    title: 'GitHub integration page emits duplicated slug in Jumpstart CTA URL (githubgithub-f9mgfx)',
    observedBehavior:
      'The primary integration CTA button on metorial.com/integrations/github constructs a Jumpstart URL with a doubled provider prefix: githubgithub-f9mgfx.',
    evidence: [
      'Page: https://metorial.com/integrations/github',
      'Rendered CTA link contains duplicated prefix token: githubgithub-f9mgfx',
      'Likely template concatenation bug (`${provider}${slug}` where `slug` already starts with `github-`)'
    ],
    impact:
      'Users clicking the quickstart/jumpstart CTA risk routing to a malformed template identifier or mismatched integration lookup.',
    recommendedFix:
      'Deduplicate the slug construction so the prefix is not prepended twice when the slug already contains the provider identifier.',
    verifiedAt: '2026-12-21'
  },
  {
    id: 'live-04-github-integration-markdown-and-codex-cli',
    surface: 'metorial.com/integrations',
    url: 'https://metorial.com/integrations/github',
    severity: 'medium',
    category: 'cli_snippet',
    title: 'Unrendered raw **create** markdown and missing newline in Codex CLI setup command',
    observedBehavior:
      'The GitHub integration instructions display raw Markdown asterisks (`**create**`) in rendered copy and concatenate two shell statements without a newline separator in the Codex CLI command block.',
    evidence: [
      'Rendered DOM text literally contains "**create**" instead of bold <strong>create</strong> markup',
      'Codex CLI copy-paste snippet joins consecutive command tokens without a line break or `&&` separator'
    ],
    impact:
      'Developers copying the Codex CLI onboarding snippet directly into a terminal encounter immediate shell syntax or argument errors.',
    recommendedFix:
      'Parse inline Markdown consistently in integration descriptions and insert an explicit newline (or `&&`) between commands in the Codex CLI snippet template.',
    verifiedAt: '2026-12-21'
  },
  {
    id: 'live-05-signup-cloudflare-beacon-csp',
    surface: 'id.metorial.com',
    url: 'https://id.metorial.com/signup',
    severity: 'low',
    category: 'csp_security',
    title: 'Cloudflare Web Analytics beacon script blocked by Content-Security-Policy on signup page',
    observedBehavior:
      'Loading id.metorial.com/signup triggers a browser Content-Security-Policy violation blocking the injected Cloudflare Insights beacon script (`static.cloudflareinsights.com/beacon.min.js`).',
    evidence: [
      'Page: https://id.metorial.com/signup',
      'Browser console reports CSP `script-src` refusal for Cloudflare beacon script',
      'Auth page keeps strict CSP (good), but Cloudflare proxy still auto-injects the disallowed beacon tag'
    ],
    impact:
      'Generates noisy CSP violation reports on the authentication surface and drops signup funnel telemetry while signaling a mismatch between Cloudflare edge injection and origin CSP policy.',
    recommendedFix:
      'Disable Cloudflare Web Analytics auto-injection on the id.metorial.com auth subdomain (preferred for high-assurance auth pages) rather than loosening script-src.',
    verifiedAt: '2026-12-21'
  }
];
