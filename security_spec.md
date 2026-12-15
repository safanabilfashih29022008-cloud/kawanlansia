# KawanLansia Security Specification (Phase 0)

## 1. Data Invariants
1. Seluruh dokumen PII (`UserAccount`, `SeniorProfile`, `Booking`, `ActivityReport`, `FamilyNote`, `UserPreferences`) diisolasi di bawah `/users/{userId}` dan hanya dapat dibaca/ditulis oleh pemilik akun (`request.auth.uid == userId`) dengan `email_verified == true`.
2. Setiap subkoleksi di bawah `/users/{userId}/...` wajib memverifikasi keberadaan dokumen induk `/users/{userId}` (`exists(...)` atau `existsAfter(...)` saat inisialisasi batch).
3. `Booking` memiliki mesin status terarah (`terjadwal -> berlangsung -> selesai` atau `terjadwal -> dibatalkan`). Setelah mencapai status terminal (`selesai` atau `dibatalkan`), dokumen `Booking` tidak dapat diubah lagi.
4. `ActivityReport` wajib merujuk `bookingId` yang valid dan benar-benar ada pada `/users/{userId}/bookings/{bookingId}`.
5. Seluruh timestamp (`createdAt`, `updatedAt`) wajib menggunakan server timestamp (`request.time`).

## 2. The "Dirty Dozen" Payloads (Harus Ditolak `PERMISSION_DENIED`)
1. **Unauthenticated Read/Write**: Membaca `/users/u1/bookings/b1` saat `request.auth == null`.
2. **Cross-Tenant PII Read**: User `u2` mencoba `get` `/users/u1/profiles/senior`.
3. **Unverified Email Write**: User `u1` dengan `email_verified: false` mencoba membuat `Booking`.
4. **Shadow Field Injection**: Membuat `Booking` dengan field tambahan tersembunyi seperti `isFree: true` atau `role: 'admin'`.
5. **Identity Spoofing**: User `u1` membuat `FamilyNote` di `/users/u1/notes/n1` dengan `ownerId: 'u2'`.
6. **ID Poisoning**: Membuat dokumen dengan ID melebihi 128 karakter atau berisi karakter ilegal (`/`, `$`, spasi).
7. **Terminal State Violation**: Mengubah `Booking` yang berstatus `selesai` kembali menjadi `terjadwal`.
8. **State Shortcutting / Illegal Field Update**: Mengubah `totalCost` atau `companionId` saat aksi update status `Booking`.
9. **Client Timestamp Forgery**: Mengirim `createdAt` manual dari klien yang tidak sama dengan `request.time`.
10. **String Size Exhaustion**: Mengirim `companionNote` sepanjang > 1.000 karakter atau `notes` > 500 karakter.
11. **Array Type/Size Poisoning**: Mengirim `activitiesCompleted` berisi > 15 item atau elemen non-string.
12. **Orphaned Report**: Membuat `ActivityReport` dengan `bookingId` yang tidak ada di `/users/{userId}/bookings`.
