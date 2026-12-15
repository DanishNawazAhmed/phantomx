// Default lists used by the rule engine. Configurable per user later (Settings). Examples only:
// replace with the brands that matter to your organisation before real use.

/** Protected brand domains (default 16). Brand labels shorter than 4 characters are not matched by name. */
export const PROTECTED_BRANDS = Object.freeze([
  'microsoft.com', 'google.com', 'apple.com', 'amazon.com', 'paypal.com', 'netflix.com',
  'dropbox.com', 'docusign.com', 'adobe.com', 'linkedin.com', 'facebook.com', 'instagram.com',
  'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'dhl.com'
]);

/** Suspicious TLDs (configurable). zip and mov are real TLDs with legitimate use, so they are left out. */
export const SUSPICIOUS_TLDS = Object.freeze(['tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'icu', 'monster']);

export const URL_SHORTENERS = Object.freeze([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly'
]);

export const FREE_MAIL_DOMAINS = Object.freeze([
  'gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'protonmail.com',
  'icloud.com', 'aol.com', 'gmx.com', 'mail.com'
]);
