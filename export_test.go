package idtoken

import "time"

func SetClock(r *RemoteKeySet, now func() time.Time) { r.now = now }
