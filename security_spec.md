# Security Specification — Classroom Smart Board WebRTC Signaling Rules

## 1. Data Invariants
1. **Default Deny**: All unspecified Firestore paths are denied read and write access (`match /{document=**} { allow read, write: if false; }`).
2. **Strict Admin Isolation on `/admins/{userId}`**: Restricted to verified Firebase Auth admins (`email_verified == true`), with bootstrapped admin `vishal@appmakers.work.gd`.
3. **Ephemeral Signaling Rooms (`/rooms/{roomId}`)**:
   - `roomId` must be a 32-character lowercase hex digest derived from the 16-character room key (`isRoomId(roomId)`).
   - `list` is disabled (`allow list: if false`) so rooms cannot be enumerated.
   - `hostUid` must equal `request.auth.uid`, and `expiresAt` must be in the future within 13 hours of `request.time`.
   - Only the current host (or a new host reclaiming an expired room) can update a room; only the host can delete it.
4. **Encrypted Join Handshakes (`/rooms/{roomId}/joins/{joinId}`)**:
   - `joinId` must pass `isValidId(joinId)` and match `request.auth.uid` for guest creation.
   - Room existence and non-expiration are verified via `exists(roomPath(roomId)) && get(roomPath(roomId)).data.expiresAt > request.time`.
   - Guests can write only `['offer', 'createdAt']` (`createdAt == request.time`, `offer.size() <= 20000`).
   - Only the room host (`isRoomHost(roomId)`) can list joins and update `answer` (`affectedKeys().hasOnly(['answer'])`, `offer` and `createdAt` immutable).
   - Only the guest (`request.auth.uid == joinId`) or the room host can read (`get`) or delete a join record.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unmatched Collection Access**: Reading or writing `/secret/doc` -> `PERMISSION_DENIED`.
2. **Unverified Email Admin Spoof**: Auth email equals `vishal@appmakers.work.gd` with `email_verified: false` listing `/admins` -> `PERMISSION_DENIED`.
3. **Self-Admin Escalation**: Unauthenticated or non-admin user writes `/admins/user_1` -> `PERMISSION_DENIED`.
4. **Room Enumeration**: Calling `list` on `/rooms` -> `PERMISSION_DENIED`.
5. **Invalid Room ID**: Writing `/rooms/shortid` (not 32 lowercase hex chars) -> `PERMISSION_DENIED`.
6. **Host UID Spoofing**: Creating `/rooms/{roomId}` with `hostUid != request.auth.uid` -> `PERMISSION_DENIED`.
7. **Excessive Room TTL**: Creating `/rooms/{roomId}` with `expiresAt > request.time + 13h` -> `PERMISSION_DENIED`.
8. **Orphaned / Expired Join**: Guest creating `/rooms/{missingRoomId}/joins/{uid}` -> `PERMISSION_DENIED`.
9. **Join Impersonation**: User A creating `/rooms/{roomId}/joins/userB` -> `PERMISSION_DENIED`.
10. **Shadow Field Injection on Join**: Guest sending `{ offer, createdAt, answer: "spoof" }` -> `PERMISSION_DENIED`.
11. **Oversized Offer Payload**: Guest sending `offer` > 20,000 chars -> `PERMISSION_DENIED`.
12. **Guest Answering Own Offer / Mutating Offer**: Guest updating `answer` or host mutating `offer` -> `PERMISSION_DENIED`.
