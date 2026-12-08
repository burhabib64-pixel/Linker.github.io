# Security Specification - StreamVault

## Data Invariants
1.  **Ownership**: Every video document must have a `userId` field matching the creator's UID.
2.  **Immutability**: `userId` and `createdAt` cannot be changed after creation.
3.  **Integrity**: Titles, categories, and descriptions must not exceed specified size limits.
4.  **Privacy**: Users can only read, update, or delete their own video metadata documents.

## Dirty Dozen Payloads

### 1. Unauthenticated Create
**Target**: `create /videos/v1`
**Payload**: `{ "title": "Hacker Video", "url": "...", "userId": "attacker_uid" }`
**Auth**: `null`
**Expected**: `PERMISSION_DENIED`

### 2. Identity Spoofing (Wrong userId)
**Target**: `create /videos/v2`
**Payload**: `{ "title": "My Video", "url": "...", "userId": "victim_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 3. Identity Theft (Update Owner)
**Target**: `update /videos/v3`
**Payload**: `{ "userId": "attacker_uid" }`
**Auth**: `{ "uid": "victim_uid" }`
**Expected**: `PERMISSION_DENIED`

### 4. Resource Poisoning (Giant Title)
**Target**: `create /videos/v4`
**Payload**: `{ "title": "A".repeat(1000), ... }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 5. Metadata Overflow (Giant Description)
**Target**: `create /videos/v5`
**Payload**: `{ "desc": "B".repeat(5000), ... }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 6. Invalid Type (Integer Title)
**Target**: `create /videos/v6`
**Payload**: `{ "title": 123, ... }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 7. Unauthorized List (Read All)
**Target**: `list /videos`
**Auth**: `{ "uid": "attacker_uid" }`
**Query**: No filter on `userId`
**Expected**: `PERMISSION_DENIED`

### 8. Cross-User Delete
**Target**: `delete /videos/victim_video`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 9. State Shortcut (Missing Required Field)
**Target**: `create /videos/v9`
**Payload**: `{ "url": "..." }` // Missing title/userId
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 10. Temporal Integrity (Future Timestamp)
**Target**: `create /videos/v10`
**Payload**: `{ "createdAt": "2099-01-01T00:00:00Z", ... }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 11. Malicious ID (Long Path)
**Target**: `create /videos/` + "A".repeat(200)
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 12. Shadow Update (Ghost Field)
**Target**: `update /videos/v12`
**Payload**: `{ "isVerified": true }`
**Auth**: `{ "uid": "owner_uid" }`
**Expected**: `PERMISSION_DENIED`
