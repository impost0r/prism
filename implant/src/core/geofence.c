#include "../../include/prism.h"

// Geofencing was removed — detonation is no longer gated on locale, timezone,
// or AD domain. This file is kept as an empty translation unit so the build's
// source list needs no changes; the geo_* fields on PRISM_CONFIG remain
// (inert) until a follow-up removes them from the struct and the builder.
