# Security Specification - StreamVault

## Data Invariants
1. **Ownership**: Every video document must have a `userId` field matching `request.auth.uid`.
2. **Immutability**: `userId` and `createdAt` cannot be changed after creation (`createdAt == request.time` on create).
3. **Integrity**: Titles (`<= 200`), categories (`<= 100`), descriptions (`<= 2000`), URLs (`<= 2000`), and thumbnails (`<= 100000`) must stay within strict size limits, and `visibility` must be `'public'` or `'private'`.
4. **Public Viewing / Private Protection**: Videos with `visibility == 'public'` contain zero PII and can be read/listed by anyone; videos with `visibility == 'private'` can only be read, updated, or deleted by their owner (`userId == request.auth.uid`).

## Dirty Dozen Payloads

### 1. Unauthenticated Create
**Target**: `create /videos/v1`
**Payload**: `{ "title": "Hacker Video", "url": "/api/media/a.mp4", "visibility": "public", "userId": "attacker_uid" }`
**Auth**: `null`
**Expected**: `PERMISSION_DENIED`

### 2. Identity Spoofing (Wrong userId)
**Target**: `create /videos/v2`
**Payload**: `{ "title": "My Video", "url": "/api/media/a.mp4", "visibility": "public", "userId": "victim_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 3. Identity Theft (Update Owner)
**Target**: `update /videos/v3`
**Payload**: `{ "userId": "attacker_uid" }`
**Auth**: `{ "uid": "victim_uid" }`
**Expected**: `PERMISSION_DENIED`

### 4. Resource Poisoning (Giant Title)
**Target**: `create /videos/v4`
**Payload**: `{ "title": "A".repeat(1000), "url": "/api/media/a.mp4", "visibility": "public", "userId": "attacker_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 5. Metadata Overflow (Giant Description)
**Target**: `create /videos/v5`
**Payload**: `{ "desc": "B".repeat(5000), "title": "Ok", "url": "/api/media/a.mp4", "visibility": "public", "userId": "attacker_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 6. Invalid Type (Integer Title)
**Target**: `create /videos/v6`
**Payload**: `{ "title": 123, "url": "/api/media/a.mp4", "visibility": "public", "userId": "attacker_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 7. Unauthorized List of Private Videos
**Target**: `list /videos`
**Auth**: `{ "uid": "attacker_uid" }`
**Query**: `where('visibility', '==', 'private')` (without owner filter)
**Expected**: `PERMISSION_DENIED`

### 8. Cross-User Delete
**Target**: `delete /videos/victim_video`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 9. State Shortcut (Missing Required Field)
**Target**: `create /videos/v9`
**Payload**: `{ "url": "/api/media/a.mp4" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 10. Temporal Integrity (Future Timestamp)
**Target**: `create /videos/v10`
**Payload**: `{ "createdAt": "2099-01-01T00:00:00Z", "title": "Future", "url": "/api/media/a.mp4", "visibility": "public", "userId": "attacker_uid" }`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 11. Malicious ID (Long Path)
**Target**: `create /videos/` + `"A".repeat(200)`
**Auth**: `{ "uid": "attacker_uid" }`
**Expected**: `PERMISSION_DENIED`

### 12. Shadow Update (Ghost Field)
**Target**: `update /videos/v12`
**Payload**: `{ "isVerified": true }`
**Auth**: `{ "uid": "owner_uid" }`
**Expected**: `PERMISSION_DENIED`
