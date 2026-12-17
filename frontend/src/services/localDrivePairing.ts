import { isLocalDrive } from "./backendRouter";
import {
  type CompanionPairingErrorKind,
  hasStoredPairingKey,
  isCompanionAuthSignatureMismatch,
  isCompanionPairingMissing,
} from "./companion";

export type { CompanionPairingErrorKind };

export function getLocalDrivePairingErrorKind(connectionId: string, error: unknown): CompanionPairingErrorKind | null {
  if (!isLocalDrive(connectionId)) return null;
  if (isCompanionAuthSignatureMismatch(error)) return "signature";
  if (!hasStoredPairingKey() || isCompanionPairingMissing(error)) return "pairing_required";
  return null;
}
