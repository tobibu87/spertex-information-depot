;; spertex-information-depot
;;
;; Advanced data preservation and access management system
;; Built for secure information archival and retrieval operations

;; System Response Constants for Error Management
(define-constant VAULT_ACCESS_DENIED (err u300))         ;; Administrative privilege required
(define-constant VAULT_ENTRY_MISSING (err u301))         ;; Entry retrieval unsuccessful
(define-constant VAULT_ENTRY_CONFLICT (err u302))        ;; Entry identifier already exists
(define-constant VAULT_LABEL_INVALID (err u303))         ;; Label parameter validation failed
(define-constant VAULT_SIZE_INVALID (err u304))          ;; Size parameter outside bounds
(define-constant VAULT_UNAUTHORIZED (err u305))          ;; Authentication verification failed
(define-constant VAULT_CREATOR_MISMATCH (err u306))      ;; Creator identity verification failed
(define-constant VAULT_CATEGORY_MALFORMED (err u307))    ;; Category structure invalid
(define-constant VAULT_PERMISSION_DENIED (err u308))     ;; Access privilege insufficient

;; Administrative Control Definition
(define-constant vault-administrator tx-sender)

;; Sequential Entry Counter Management
(define-data-var entry-sequence-tracker uint u0)

;; Permission Management Storage
(define-map viewer-authorization-map
  { entry-id: uint, viewer-address: principal }
  { access-granted: bool }
)

;; Primary Information Storage Structure
(define-map information-vault-storage
  { entry-id: uint }
  {
    title-descriptor: (string-ascii 64),
    creator-address: principal,
    data-volume: uint,
    creation-timestamp: uint,
    description-field: (string-ascii 128),
    category-list: (list 10 (string-ascii 32))
  }
)

;; Internal Validation Functions

;; Verifies entry existence in vault storage
(define-private (entry-exists-check (entry-id uint))
  (is-some (map-get? information-vault-storage { entry-id: entry-id }))
)

;; Validates creator authorization for specific entry
(define-private (creator-authorization-check (entry-id uint) (requesting-principal principal))
  (match (map-get? information-vault-storage { entry-id: entry-id })
    entry-information (is-eq (get creator-address entry-information) requesting-principal)
    false
  )
)

;; Retrieves data volume for specified entry
(define-private (get-entry-data-volume (entry-id uint))
  (default-to u0
    (get data-volume
      (map-get? information-vault-storage { entry-id: entry-id })
    )
  )
)

;; Validates single category element structure
(define-private (category-element-validator (category-item (string-ascii 32)))
  (and 
    (> (len category-item) u0)
    (< (len category-item) u33)
  )
)

;; Validates complete category list structure
(define-private (category-list-validator (category-collection (list 10 (string-ascii 32))))
  (and
    (> (len category-collection) u0)
    (<= (len category-collection) u10)
    (is-eq (len (filter category-element-validator category-collection)) (len category-collection))
  )
)

;; Public Interface Functions

;; Access Control: Grant viewer permissions
(define-public (authorize-viewer-access (entry-id uint) (viewer-principal principal))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    ;; Validation sequence
    (asserts! (entry-exists-check entry-id) VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get creator-address entry-information) tx-sender) VAULT_UNAUTHORIZED)

    (ok true)
  )
)

;; Access Control: Revoke viewer permissions
(define-public (revoke-viewer-access (entry-id uint) (viewer-principal principal))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    ;; Security validation
    (asserts! (entry-exists-check entry-id) VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get creator-address entry-information) tx-sender) VAULT_UNAUTHORIZED)
    (asserts! (not (is-eq viewer-principal (get creator-address entry-information))) VAULT_PERMISSION_DENIED)

    ;; Update access permissions
    (map-set viewer-authorization-map
      { entry-id: entry-id, viewer-address: viewer-principal }
      { access-granted: false }
    )
    (ok true)
  )
)

;; Entry Creation: Store new information entry
(define-public (store-information-entry
  (title-descriptor (string-ascii 64))
  (data-volume uint)
  (description-field (string-ascii 128))
  (category-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entry-id (+ (var-get entry-sequence-tracker) u1))
    )
    ;; Input validation sequence
    (asserts! (> (len title-descriptor) u0) VAULT_LABEL_INVALID)
    (asserts! (< (len title-descriptor) u65) VAULT_LABEL_INVALID)
    (asserts! (> data-volume u0) VAULT_SIZE_INVALID)
    (asserts! (< data-volume u1000000000) VAULT_SIZE_INVALID)
    (asserts! (> (len description-field) u0) VAULT_LABEL_INVALID)
    (asserts! (< (len description-field) u129) VAULT_LABEL_INVALID)
    (asserts! (category-list-validator category-list) VAULT_CATEGORY_MALFORMED)

    ;; Store entry in vault
    (map-insert information-vault-storage
      { entry-id: new-entry-id }
      {
        title-descriptor: title-descriptor,
        creator-address: tx-sender,
        data-volume: data-volume,
        creation-timestamp: block-height,
        description-field: description-field,
        category-list: category-list
      }
    )

    ;; Initialize creator access permissions
    (map-insert viewer-authorization-map
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { access-granted: true }
    )

    ;; Update sequence counter
    (var-set entry-sequence-tracker new-entry-id)
    (ok new-entry-id)
  )
)

;; Entry Management: Update existing entry parameters
(define-public (modify-entry-parameters
  (entry-id uint)
  (updated-title (string-ascii 64))
  (updated-volume uint)
  (updated-description (string-ascii 128))
  (updated-categories (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry-data (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    ;; Authorization and validation checks
    (asserts! (entry-exists-check entry-id) VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get creator-address current-entry-data) tx-sender) VAULT_UNAUTHORIZED)
    (asserts! (> (len updated-title) u0) VAULT_LABEL_INVALID)
    (asserts! (< (len updated-title) u65) VAULT_LABEL_INVALID)
    (asserts! (> updated-volume u0) VAULT_SIZE_INVALID)
    (asserts! (< updated-volume u1000000000) VAULT_SIZE_INVALID)
    (asserts! (> (len updated-description) u0) VAULT_LABEL_INVALID)
    (asserts! (< (len updated-description) u129) VAULT_LABEL_INVALID)
    (asserts! (category-list-validator updated-categories) VAULT_CATEGORY_MALFORMED)

    ;; Update entry information
    (map-set information-vault-storage
      { entry-id: entry-id }
      (merge current-entry-data {
        title-descriptor: updated-title,
        data-volume: updated-volume,
        description-field: updated-description,
        category-list: updated-categories
      })
    )
    (ok true)
  )
)

;; Ownership Transfer: Change entry creator
(define-public (transfer-entry-ownership (entry-id uint) (new-creator principal))
  (let
    (
      (current-entry-data (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    ;; Security verification
    (asserts! (entry-exists-check entry-id) VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get creator-address current-entry-data) tx-sender) VAULT_UNAUTHORIZED)

    ;; Transfer ownership
    (map-set information-vault-storage
      { entry-id: entry-id }
      (merge current-entry-data { creator-address: new-creator })
    )
    (ok true)
  )
)

;; Data Retrieval: Get entry categories
(define-public (retrieve-entry-categories (entry-id uint))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    (ok (get category-list entry-information))
  )
)

;; Data Retrieval: Get entry creator
(define-public (retrieve-entry-creator (entry-id uint))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    (ok (get creator-address entry-information))
  )
)

;; Data Retrieval: Get creation timestamp
(define-public (retrieve-creation-timestamp (entry-id uint))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    (ok (get creation-timestamp entry-information))
  )
)

;; Data Retrieval: Get entry data volume
(define-public (retrieve-data-volume (entry-id uint))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    (ok (get data-volume entry-information))
  )
)

;; Data Retrieval: Get entry description
(define-public (retrieve-entry-description (entry-id uint))
  (let
    (
      (entry-information (unwrap! (map-get? information-vault-storage { entry-id: entry-id }) VAULT_ENTRY_MISSING))
    )
    (ok (get description-field entry-information))
  )
)

;; Statistics: Get total entry count
(define-public (get-total-entries-count)
  (ok (var-get entry-sequence-tracker))
)

;; Access Verification: Check viewer permissions
(define-public (verify-viewer-permissions (entry-id uint) (viewer-address principal))
  (let
    (
      (permission-data (unwrap! (map-get? viewer-authorization-map { entry-id: entry-id, viewer-address: viewer-address }) VAULT_PERMISSION_DENIED))
    )
    (ok (get access-granted permission-data))
  )
)

