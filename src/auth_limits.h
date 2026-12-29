#pragma once

/* Time budget shared by irhellod and pam_irhello.so (C and C++).
 *
 * The daemon never scans longer than IRHELLO_SCAN_BUDGET_MS after it sent SCANNING, and PAM always
 * waits longer than that. PAM therefore never hangs up on a scan that is still running, so every
 * failed attempt reaches the lockout counter. */
#define IRHELLO_MAX_TIMEOUT_MS     6000  /* upper bound for config timeout_ms */
#define IRHELLO_MAX_COVER_WAIT_MS  8000  /* upper bound for config cover_wait_ms */
#define IRHELLO_SCAN_BUDGET_MS    15000  /* both of the above + 1 s to notice a closed cover */
#define IRHELLO_START_TIMEOUT_MS   4000  /* socket activation + model loading, up to SCANNING */
#define IRHELLO_PAM_GRACE_MS       1000  /* camera teardown + reply */
#define IRHELLO_PAM_SCAN_WAIT_MS  (IRHELLO_SCAN_BUDGET_MS + IRHELLO_PAM_GRACE_MS)

#if IRHELLO_SCAN_BUDGET_MS < IRHELLO_MAX_TIMEOUT_MS + IRHELLO_MAX_COVER_WAIT_MS
#error "scan budget must cover the longest configurable cover wait plus scan"
#endif
