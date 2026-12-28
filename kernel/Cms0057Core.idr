module Cms0057Core

import Data.Bits
import Data.So

%default total

public export
urgentSlaMinutes : Integer
urgentSlaMinutes = 4320

public export
standardSlaMinutes : Integer
standardSlaMinutes = 10080

public export
slaLimitMinutes : Bits8 -> Integer
slaLimitMinutes 0 = standardSlaMinutes
slaLimitMinutes _ = urgentSlaMinutes

boolJson : Bool -> String
boolJson True = "true"
boolJson False = "false"

outcomeName : Bits8 -> String
outcomeName 1 = "approved"
outcomeName 2 = "denied"
outcomeName 3 = "pended"
outcomeName 4 = "partial"
outcomeName _ = "invalid"

denialRequired : Bits8 -> Bool
denialRequired 2 = True
denialRequired 4 = True
denialRequired _ = False

public export
data PriorAuthVerdict : Integer -> Integer -> Bits8 -> Type where
  InvalidPriorAuthInput : (reason : String) -> PriorAuthVerdict elapsed limit phi
  PriorAuthNonCompliant :
    (reason : String) ->
    (0 nonNeg : So (elapsed >= 0)) ->
    PriorAuthVerdict elapsed limit phi
  PriorAuthCompliant :
    (0 nonNeg : So (elapsed >= 0)) ->
    (0 withinSla : So (elapsed <= limit)) ->
    (0 noPhiLeak : So (phi == 0)) ->
    PriorAuthVerdict elapsed limit phi

decidePriorAuth :
  (isUrgent : Bits8) -> (elapsed : Integer) -> Bits8 -> Bits8 -> Bits8 -> Bits8 -> (hasPhiLeak : Bits8) ->
  PriorAuthVerdict elapsed (slaLimitMinutes isUrgent) hasPhiLeak
decidePriorAuth isUrgent elapsed outcomeCode hasDenialReason hasPasProfile hasX12Mapping hasPhiLeak =
  if outcomeCode < 1 || outcomeCode > 4
    then InvalidPriorAuthInput "INVALID_OUTCOME_CODE"
    else case choose (elapsed >= 0) of
      Right _ => InvalidPriorAuthInput "NEGATIVE_ELAPSED_MINUTES"
      Left nonNeg =>
        case choose (hasPhiLeak == 0) of
          Right _ => PriorAuthNonCompliant "PHI_EXPOSURE_IN_FREE_TEXT" nonNeg
          Left noPhi =>
            case choose (elapsed <= slaLimitMinutes isUrgent) of
              Right _ =>
                let slaRsn = if isUrgent /= 0 then "URGENT_72H_SLA_BREACHED" else "STANDARD_7D_SLA_BREACHED"
                in PriorAuthNonCompliant slaRsn nonNeg
              Left withinSla =>
                if denialRequired outcomeCode && hasDenialReason == 0
                  then PriorAuthNonCompliant "MISSING_SPECIFIC_DENIAL_REASON" nonNeg
                  else if hasPasProfile == 0
                    then PriorAuthNonCompliant "MISSING_DAVINCI_PAS_PROFILE" nonNeg
                    else if hasX12Mapping == 0
                      then PriorAuthNonCompliant "MISSING_X12_278_MAPPING" nonNeg
                      else PriorAuthCompliant nonNeg withinSla noPhi

public export
evaluatePriorAuthSlaInt :
  Bits8 -> Integer -> Bits8 -> Bits8 -> Bits8 -> Bits8 -> Bits8 -> String
evaluatePriorAuthSlaInt isUrgent elapsed outcomeCode hasDenialReason hasPasProfile hasX12Mapping hasPhiLeak =
  let lim = slaLimitMinutes isUrgent
      overMinutes = if elapsed > lim then elapsed - lim else 0
      priorityLabel = if isUrgent /= 0 then "urgent" else "standard"
  in case decidePriorAuth isUrgent elapsed outcomeCode hasDenialReason hasPasProfile hasX12Mapping hasPhiLeak of
    InvalidPriorAuthInput rsn =>
      "{\"valid\":false,\"compliant\":false,\"decision\":\"FAIL\",\"reason\":\"" ++ rsn ++
      "\",\"priority\":\"" ++ priorityLabel ++
      "\",\"outcome\":\"" ++ outcomeName outcomeCode ++
      "\",\"elapsed_minutes\":" ++ show elapsed ++
      ",\"sla_limit_minutes\":" ++ show lim ++
      ",\"sla_overage_minutes\":" ++ show overMinutes ++
      ",\"proof_erased\":true,\"totality\":\"total\"}"
    PriorAuthNonCompliant rsn _ =>
      "{\"valid\":true,\"compliant\":false,\"decision\":\"FAIL\",\"reason\":\"" ++ rsn ++
      "\",\"priority\":\"" ++ priorityLabel ++
      "\",\"outcome\":\"" ++ outcomeName outcomeCode ++
      "\",\"elapsed_minutes\":" ++ show elapsed ++
      ",\"sla_limit_minutes\":" ++ show lim ++
      ",\"sla_overage_minutes\":" ++ show overMinutes ++
      ",\"proof_erased\":true,\"totality\":\"total\"}"
    PriorAuthCompliant _ _ _ =>
      "{\"valid\":true,\"compliant\":true,\"decision\":\"PASS\",\"reason\":\"CMS_0057_F_PRIOR_AUTH_CONFORMANT\",\"priority\":\"" ++
      priorityLabel ++
      "\",\"outcome\":\"" ++ outcomeName outcomeCode ++
      "\",\"elapsed_minutes\":" ++ show elapsed ++
      ",\"sla_limit_minutes\":" ++ show lim ++
      ",\"sla_overage_minutes\":0,\"proof_erased\":true,\"totality\":\"total\"}"

countApiBits : Bits8 -> Integer
countApiBits m =
  (if (m .&. 1) /= 0 then 1 else 0) +
  (if (m .&. 2) /= 0 then 1 else 0) +
  (if (m .&. 4) /= 0 then 1 else 0) +
  (if (m .&. 8) /= 0 then 1 else 0)

public export
data CmsBatchVerdict :
  (arts : Integer) ->
  (mask : Bits8) -> (reqAll : Bits8) ->
  (r4Ok : Bits8) -> (authOk : Bits8) ->
  (sla : Integer) -> (mSla : Integer) ->
  (den : Integer) -> (mDen : Integer) ->
  (prf : Integer) -> (mPrf : Integer) ->
  (phi : Integer) -> (mPhi : Integer) -> Type where
  CmsBatchPass :
    (0 nonEmpty : So (arts > 0)) ->
    (0 r4Proof : So (r4Ok /= 0)) ->
    (0 authProof : So (authOk /= 0)) ->
    (0 apisProof : So (reqAll == 0 || (mask .&. 15) == 15)) ->
    (0 slaProof : So (sla <= mSla)) ->
    (0 denProof : So (den <= mDen)) ->
    (0 prfProof : So (prf <= mPrf)) ->
    (0 phiProof : So (phi <= mPhi)) ->
    CmsBatchVerdict arts mask reqAll r4Ok authOk sla mSla den mDen prf mPrf phi mPhi
  CmsBatchFail :
    (reason : String) ->
    CmsBatchVerdict arts mask reqAll r4Ok authOk sla mSla den mDen prf mPrf phi mPhi

decideCmsBatch :
  (arts : Integer) ->
  (mask : Bits8) -> (reqAll : Bits8) ->
  (r4Ok : Bits8) -> (authOk : Bits8) ->
  (sla : Integer) -> (mSla : Integer) ->
  (den : Integer) -> (mDen : Integer) ->
  (prf : Integer) -> (mPrf : Integer) ->
  (phi : Integer) -> (mPhi : Integer) ->
  CmsBatchVerdict arts mask reqAll r4Ok authOk sla mSla den mDen prf mPrf phi mPhi
decideCmsBatch arts mask reqAll r4Ok authOk sla mSla den mDen prf mPrf phi mPhi =
  if sla < 0 || mSla < 0 || den < 0 || mDen < 0 || prf < 0 || mPrf < 0 || phi < 0 || mPhi < 0
    then CmsBatchFail "INVALID_NEGATIVE_COUNT"
    else case choose (arts > 0) of
      Right _ => CmsBatchFail "NO_FHIR_ARTIFACTS"
      Left nonEmpty =>
        case choose (r4Ok /= 0) of
          Right _ => CmsBatchFail "NON_FHIR_R4_VERSION"
          Left r4Prf =>
            case choose (authOk /= 0) of
              Right _ => CmsBatchFail "MISSING_SMART_OAUTH2_SECURITY"
              Left authPrf =>
                case choose (reqAll == 0 || (mask .&. 15) == 15) of
                  Right _ => CmsBatchFail "MISSING_MANDATORY_CMS_0057_APIS"
                  Left apisPrf =>
                    case choose (phi <= mPhi) of
                      Right _ => CmsBatchFail "PHI_LEAK_EXCEEDED"
                      Left phiPrf =>
                        case choose (sla <= mSla) of
                          Right _ => CmsBatchFail "SLA_BREACHES_EXCEEDED"
                          Left slaPrf =>
                            case choose (den <= mDen) of
                              Right _ => CmsBatchFail "MISSING_DENIAL_REASONS_EXCEEDED"
                              Left denPrf =>
                                case choose (prf <= mPrf) of
                                  Right _ => CmsBatchFail "PROFILE_ERRORS_EXCEEDED"
                                  Left prfPrf =>
                                    CmsBatchPass nonEmpty r4Prf authPrf apisPrf slaPrf denPrf prfPrf phiPrf

clampScore : Integer -> Integer
clampScore s = if s < 0 then 0 else if s > 100 then 100 else s

gradeFromScore : Integer -> String
gradeFromScore s =
  if s >= 95 then "A"
  else if s >= 85 then "B"
  else if s >= 70 then "C"
  else if s >= 50 then "D"
  else "F"

public export
evaluateCms0057BatchInt :
  Integer -> Bits8 -> Bits8 -> Bits8 -> Bits8 ->
  Integer -> Integer -> Integer -> Integer ->
  Integer -> Integer -> Integer -> Integer -> String
evaluateCms0057BatchInt arts mask reqAll r4Ok authOk sla den prf phi mSla mDen mPrf mPhi =
  let covered = countApiBits mask
      missingApis = if reqAll /= 0 then 4 - covered else 0
      r4Pen = if r4Ok == 0 then 20 else 0
      authPen = if authOk == 0 then 20 else 0
      apiPen = missingApis * 12
      rawPen = phi * 30 + sla * 15 + den * 15 + prf * 10 + r4Pen + authPen + apiPen
      score = if arts <= 0 then 0 else clampScore (100 - rawPen)
      grade = gradeFromScore score
      allFour = (mask .&. 15) == 15
  in case decideCmsBatch arts mask reqAll r4Ok authOk sla mSla den mDen prf mPrf phi mPhi of
    CmsBatchPass _ _ _ _ _ _ _ _ =>
      "{\"decision\":\"PASS\",\"reason\":\"CMS_0057_F_COMPLIANT\",\"score\":" ++ show score ++
      ",\"grade\":\"" ++ grade ++
      "\",\"apis_covered\":" ++ show covered ++
      ",\"all_four_apis_live\":" ++ boolJson allFour ++
      ",\"mandate_deadline\":\"2027-01-01\",\"proof_erased\":true,\"totality\":\"total\"}"
    CmsBatchFail rsn =>
      "{\"decision\":\"FAIL\",\"reason\":\"" ++ rsn ++
      "\",\"score\":" ++ show score ++
      ",\"grade\":\"" ++ grade ++
      "\",\"apis_covered\":" ++ show covered ++
      ",\"all_four_apis_live\":" ++ boolJson allFour ++
      ",\"mandate_deadline\":\"2027-01-01\",\"proof_erased\":true,\"totality\":\"total\"}"
