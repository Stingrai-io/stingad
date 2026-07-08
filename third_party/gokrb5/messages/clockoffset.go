package messages

import "time"

// ClockOffset is added to the local clock when stamping AS-REQ/TGS-REQ
// timestamps (PA-ENC-TIMESTAMP and authenticators). StingAD sets this from the
// KDC's reported time so requests succeed despite clock skew between the
// operator host and the DC — matching how impacket/NetExec behave.
var ClockOffset time.Duration
