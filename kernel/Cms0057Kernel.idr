module Cms0057Kernel

import Cms0057Core

%default total

export
evaluateCms0057Batch :
  Bits32 -> Bits8 -> Bits8 -> Bits8 -> Bits8 ->
  Bits32 -> Bits32 -> Bits32 -> Bits32 ->
  Bits32 -> Bits32 -> Bits32 -> Bits32 -> String
evaluateCms0057Batch arts mask reqAll r4Ok authOk sla den prf phi mSla mDen mPrf mPhi =
  evaluateCms0057BatchInt
    (cast arts) mask reqAll r4Ok authOk
    (cast sla) (cast den) (cast prf) (cast phi)
    (cast mSla) (cast mDen) (cast mPrf) (cast mPhi)

export
evaluatePriorAuthSla :
  Bits8 -> Int64 -> Bits8 -> Bits8 -> Bits8 -> Bits8 -> Bits8 -> String
evaluatePriorAuthSla isUrgent elapsedMinutes outcomeCode hasDenialReason hasPasProfile hasX12Mapping hasPhiLeak =
  evaluatePriorAuthSlaInt
    isUrgent (cast elapsedMinutes) outcomeCode hasDenialReason hasPasProfile hasX12Mapping hasPhiLeak
