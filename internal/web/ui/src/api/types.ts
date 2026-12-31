import type { components } from './ui';
import type { components as v1 } from './v1';

type S = components['schemas'];

export type Scan = S['Scan'];
export type ScanDetail = S['ScanDetail'];
export type ScanList = S['ScanList'];
export type Destination = S['Destination'];
export type FileAction = S['FileAction'];
export type ScanGroup = S['ScanGroup'];
export type Me = S['Me'];
export type Membership = S['Membership'];
export type SignedIn = S['SignedIn'];
export type AuthOptions = S['AuthOptions'];
export type Enrolment = S['Enrolment'];
export type Session = S['Session'];
export type Token = S['Token'];
export type TokenCreated = S['TokenCreated'];
export type OpsQueue = S['OpsQueue'];
export type OpsWorkers = S['OpsWorkers'];
export type SignatureVersion = S['SignatureVersion'];
export type StatusSample = S['StatusSample'];
export type User = S['User'];
export type Group = S['Group'];
export type Member = S['Member'];
export type AuditRow = S['AuditRow'];
export type Setting = S['Setting'];
export type StorageLocation = S['StorageLocation'];
export type OfferedLocation = S['OfferedLocation'];
export type Blocklist = S['Blocklist'];
export type OIDCMapRow = S['OIDCMapRow'];
export type ProblemBody = S['Problem'];
export type UIEvent = S['Event'];

export type PasswordRequest = v1['schemas']['PasswordRequest'];
