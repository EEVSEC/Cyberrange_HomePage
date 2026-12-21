# CyberRange checkout release

The checkout page is prepared for review with self-service checkout disabled. The public pricing page still uses the request-access flow. To test checkout on staging, set `data-checkout-enabled` in `checkout.html` to `true` and connect it to the staging billing service.

The local payment simulator is maintained in the separate development worktree. The release branch contains the production checkout and uses the configured billing API when enabled.

## What the review verified

- The public pricing page returned 200 and both public checkout paths returned 404. The billing quote returned 200 and allowed the `https://eevsec.com` origin. The account, subscription, verification and status CORS preflights returned 204.
- The hosted India quote returned ₹1,599.00 before GST and ₹1,886.82 including GST. At the time of review, ROOTACCESS returned ₹942.82 for the first month and ₹1,886.82 at renewal. These are observed quotes. Confirm the launch price, promotion terms and supported methods with the billing owner before updating the public pricing page.
- Local checkout tests covered INR signup and GST, USD sign-in on mobile, phone validation, coupon and method changes, payment cancellation and reopening, a changed amount and simulated confirmation. The disabled form made no billing requests.
- A browser test with mocked hosted responses verified that a provisional quote cannot open payment, reopening reuses the subscription, and the checkout waits for an active billing status. The Jekyll 3.10.0 safe build packaged the page and assets and excluded `preview/`, `release/` and `server.js`. Nine phone cases and the local router checks passed.

## Before enabling checkout

1. The site owner applies [the router patch](checkout-router.patch) to the reviewed `eevsec-router` source under `router/` in `DipeshK47/EEVSEC.com`. Compare the draft to the deployed version first. Confirm the routed site serves the checkout and its assets, both aliases redirect, and the response sends the checkout CSP, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and framing protection. Test reCAPTCHA and the Razorpay frame on the staging hostname.
2. The billing owner runs a hosted [Razorpay Test Mode subscription](https://razorpay.com/docs/payments/subscriptions/test) from signup or sign-in through the webhook and account activation. Use an API configured for Test Mode. If staging uses a separate billing host, update the checkout API origin and both CSPs in the staging build, and allow the exact staging site origin in API CORS. Confirm authenticated quotes are final, subscription responses match the total and renewal terms, and retries reuse the intended subscription. Verify at least one supported India and international payment path, and check that pending or unpaid accounts cannot enter paid features.
3. The site owner reconciles the public pricing and FAQ with the approved billing terms, verifies the purchase CTA on staging and obtains release approval before enabling checkout for customers. If checkout needs to be paused, restore the disabled setting and the request-access CTA while the billing owner reconciles payments already in progress.
