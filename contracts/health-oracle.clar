;; Smart Health Oracle Contract
;; A decentralized system for storing and managing verified lab results

;; Contract Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-ALREADY-EXISTS (err u409))
(define-constant ERR-INVALID-PARAMETERS (err u400))
(define-constant ERR-ACCESS-DENIED (err u403))
(define-constant ERR-PROVIDER-NOT-VERIFIED (err u402))
(define-constant ERR-INVALID-STATUS (err u422))

;; Data Variables
(define-data-var next-result-id uint u1)
(define-data-var next-provider-id uint u1)

;; Provider Status Enum
(define-constant PROVIDER-STATUS-PENDING u0)
(define-constant PROVIDER-STATUS-VERIFIED u1)
(define-constant PROVIDER-STATUS-SUSPENDED u2)
(define-constant PROVIDER-STATUS-REVOKED u3)

;; Lab Result Status Enum
(define-constant RESULT-STATUS-PENDING u0)
(define-constant RESULT-STATUS-VERIFIED u1)
(define-constant RESULT-STATUS-AMENDED u2)
(define-constant RESULT-STATUS-CANCELLED u3)

;; Provider Data Map
(define-map providers
    { provider-id: uint }
    {
        provider-address: principal,
        name: (string-ascii 100),
        license-number: (string-ascii 50),
        specialty: (string-ascii 100),
        status: uint,
        registered-at: uint,
        verified-at: (optional uint),
        verified-by: (optional principal)
    }
)

;; Provider Address to ID Map
(define-map provider-addresses
    { address: principal }
    { provider-id: uint }
)

;; Lab Results Data Map
(define-map lab-results
    { result-id: uint }
    {
        patient-address: principal,
        provider-id: uint,
        test-type: (string-ascii 100),
        test-category: (string-ascii 50),
        result-hash: (string-ascii 64),
        status: uint,
        created-at: uint,
        updated-at: uint,
        notes: (string-ascii 500),
        reference-ranges: (string-ascii 200)
    }
)

;; Patient Results Index Map
(define-map patient-results
    { patient: principal, result-id: uint }
    { exists: bool }
)

;; Provider Results Index Map
(define-map provider-results
    { provider-id: uint, result-id: uint }
    { exists: bool }
)

;; Access Control Map
(define-map access-permissions
    { patient: principal, accessor: principal }
    {
        granted: bool,
        granted-at: uint,
        expires-at: (optional uint),
        permissions: (list 10 (string-ascii 50))
    }
)

;; Audit Log Map
(define-map audit-log
    { log-id: uint }
    {
        action: (string-ascii 50),
        actor: principal,
        target: (optional principal),
        result-id: (optional uint),
        timestamp: uint,
        details: (string-ascii 200)
    }
)

;; Audit Log Counter
(define-data-var next-log-id uint u1)

;; Private Functions

;; Log audit trail
(define-private (log-action (action (string-ascii 50)) (target (optional principal)) (result-id (optional uint)) (details (string-ascii 200)))
    (let
        (
            (log-id (var-get next-log-id))
        )
        (map-set audit-log
            { log-id: log-id }
            {
                action: action,
                actor: tx-sender,
                target: target,
                result-id: result-id,
                timestamp: stacks-block-height,
                details: details
            }
        )
        (var-set next-log-id (+ log-id u1))
        (ok log-id)
    )
)

;; Check if provider is verified
(define-private (is-provider-verified (provider-id uint))
    (match (map-get? providers { provider-id: provider-id })
        provider (is-eq (get status provider) PROVIDER-STATUS-VERIFIED)
        false
    )
)

;; Validate result status
(define-private (is-valid-status (status uint))
    (or
        (is-eq status RESULT-STATUS-PENDING)
        (or
            (is-eq status RESULT-STATUS-VERIFIED)
            (or
                (is-eq status RESULT-STATUS-AMENDED)
                (is-eq status RESULT-STATUS-CANCELLED)
            )
        )
    )
)

;; Check if user has access to patient data
(define-private (has-access (patient principal) (accessor principal))
    (or
        (is-eq patient accessor)
        (match (map-get? access-permissions { patient: patient, accessor: accessor })
            permission (and
                (get granted permission)
                (match (get expires-at permission)
                    expiry (<= stacks-block-height expiry)
                    true
                )
            )
            false
        )
    )
)

;; Public Functions

;; Provider Management Functions

;; Register a new medical provider
(define-public (register-provider (name (string-ascii 100)) (license-number (string-ascii 50)) (specialty (string-ascii 100)))
    (let
        (
            (provider-id (var-get next-provider-id))
            (current-block stacks-block-height)
        )
        ;; Check if provider already registered
        (asserts! (is-none (map-get? provider-addresses { address: tx-sender })) ERR-ALREADY-EXISTS)
        
        ;; Validate inputs
        (asserts! (and (> (len name) u0) (> (len license-number) u0)) ERR-INVALID-PARAMETERS)
        
        ;; Store provider data
        (map-set providers
            { provider-id: provider-id }
            {
                provider-address: tx-sender,
                name: name,
                license-number: license-number,
                specialty: specialty,
                status: PROVIDER-STATUS-PENDING,
                registered-at: current-block,
                verified-at: none,
                verified-by: none
            }
        )
        
        ;; Create address mapping
        (map-set provider-addresses
            { address: tx-sender }
            { provider-id: provider-id }
        )
        
        ;; Update counter
        (var-set next-provider-id (+ provider-id u1))
        
        ;; Log action
        (unwrap-panic (log-action "PROVIDER_REGISTERED" (some tx-sender) none "New provider registration"))
        
        (ok provider-id)
    )
)

;; Verify a provider (admin only)
(define-public (verify-provider (provider-id uint))
    (begin
        ;; Only contract owner can verify providers
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Check if provider exists
        (match (map-get? providers { provider-id: provider-id })
            provider
            (begin
                ;; Update provider status
                (map-set providers
                    { provider-id: provider-id }
                    (merge provider {
                        status: PROVIDER-STATUS-VERIFIED,
                        verified-at: (some stacks-block-height),
                        verified-by: (some tx-sender)
                    })
                )
                
                ;; Log action
                (unwrap-panic (log-action "PROVIDER_VERIFIED" (some (get provider-address provider)) none "Provider verification approved"))
                
                (ok true)
            )
            ERR-NOT-FOUND
        )
    )
)

;; Revoke provider access (admin only)
(define-public (revoke-provider (provider-id uint))
    (begin
        ;; Only contract owner can revoke providers
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        
        ;; Check if provider exists
        (match (map-get? providers { provider-id: provider-id })
            provider
            (begin
                ;; Update provider status
                (map-set providers
                    { provider-id: provider-id }
                    (merge provider { status: PROVIDER-STATUS-REVOKED })
                )
                
                ;; Log action
                (unwrap-panic (log-action "PROVIDER_REVOKED" (some (get provider-address provider)) none "Provider access revoked"))
                
                (ok true)
            )
            ERR-NOT-FOUND
        )
    )
)

;; Lab Result Management Functions

;; Submit a new lab result (verified providers only)
(define-public (submit-lab-result 
    (patient-address principal)
    (test-type (string-ascii 100))
    (test-category (string-ascii 50))
    (result-hash (string-ascii 64))
    (notes (string-ascii 500))
    (reference-ranges (string-ascii 200))
)
    (let
        (
            (result-id (var-get next-result-id))
            (current-block stacks-block-height)
        )
        ;; Get provider ID
        (match (map-get? provider-addresses { address: tx-sender })
            provider-mapping
            (let ((provider-id (get provider-id provider-mapping)))
                ;; Check if provider is verified
                (asserts! (is-provider-verified provider-id) ERR-PROVIDER-NOT-VERIFIED)
                
                ;; Validate inputs
                (asserts! (and 
                    (> (len test-type) u0)
                    (and (> (len result-hash) u0) (> (len test-category) u0))
                ) ERR-INVALID-PARAMETERS)
                
                ;; Store lab result
                (map-set lab-results
                    { result-id: result-id }
                    {
                        patient-address: patient-address,
                        provider-id: provider-id,
                        test-type: test-type,
                        test-category: test-category,
                        result-hash: result-hash,
                        status: RESULT-STATUS-PENDING,
                        created-at: current-block,
                        updated-at: current-block,
                        notes: notes,
                        reference-ranges: reference-ranges
                    }
                )
                
                ;; Create patient index
                (map-set patient-results
                    { patient: patient-address, result-id: result-id }
                    { exists: true }
                )
                
                ;; Create provider index
                (map-set provider-results
                    { provider-id: provider-id, result-id: result-id }
                    { exists: true }
                )
                
                ;; Update counter
                (var-set next-result-id (+ result-id u1))
                
                ;; Log action
                (unwrap-panic (log-action "RESULT_SUBMITTED" (some patient-address) (some result-id) "New lab result submitted"))
                
                (ok result-id)
            )
            ERR-NOT-AUTHORIZED
        )
    )
)

;; Update lab result status (provider only)
(define-public (update-result-status (result-id uint) (new-status uint) (updated-notes (string-ascii 500)))
    (begin
        ;; Validate status
        (asserts! (is-valid-status new-status) ERR-INVALID-STATUS)
        
        ;; Get provider ID
        (match (map-get? provider-addresses { address: tx-sender })
            provider-mapping
            (let ((provider-id (get provider-id provider-mapping)))
                ;; Check if provider is verified
                (asserts! (is-provider-verified provider-id) ERR-PROVIDER-NOT-VERIFIED)
                
                ;; Check if result exists and belongs to provider
                (match (map-get? lab-results { result-id: result-id })
                    result
                    (begin
                        ;; Verify provider owns this result
                        (asserts! (is-eq (get provider-id result) provider-id) ERR-NOT-AUTHORIZED)
                        
                        ;; Update result
                        (map-set lab-results
                            { result-id: result-id }
                            (merge result {
                                status: new-status,
                                updated-at: stacks-block-height,
                                notes: updated-notes
                            })
                        )
                        
                        ;; Log action
                        (unwrap-panic (log-action "RESULT_UPDATED" (some (get patient-address result)) (some result-id) "Lab result status updated"))
                        
                        (ok true)
                    )
                    ERR-NOT-FOUND
                )
            )
            ERR-NOT-AUTHORIZED
        )
    )
)

;; Access Control Functions

;; Grant access to patient data
(define-public (grant-access 
    (accessor principal)
    (expires-at (optional uint))
    (permissions (list 10 (string-ascii 50)))
)
    (begin
        ;; Store permission
        (map-set access-permissions
            { patient: tx-sender, accessor: accessor }
            {
                granted: true,
                granted-at: stacks-block-height,
                expires-at: expires-at,
                permissions: permissions
            }
        )
        
        ;; Log action
        (unwrap-panic (log-action "ACCESS_GRANTED" (some accessor) none "Data access granted"))
        
        (ok true)
    )
)

;; Revoke access to patient data
(define-public (revoke-access (accessor principal))
    (begin
        ;; Remove permission
        (map-delete access-permissions { patient: tx-sender, accessor: accessor })
        
        ;; Log action
        (unwrap-panic (log-action "ACCESS_REVOKED" (some accessor) none "Data access revoked"))
        
        (ok true)
    )
)

;; Read-only Functions

;; Get provider information
(define-read-only (get-provider (provider-id uint))
    (map-get? providers { provider-id: provider-id })
)

;; Get provider by address
(define-read-only (get-provider-by-address (address principal))
    (match (map-get? provider-addresses { address: address })
        mapping (map-get? providers { provider-id: (get provider-id mapping) })
        none
    )
)

;; Get lab result (with access control)
(define-read-only (get-lab-result (result-id uint))
    (match (map-get? lab-results { result-id: result-id })
        result
        (if (has-access (get patient-address result) tx-sender)
            (some result)
            none
        )
        none
    )
)

;; Check access permissions
(define-read-only (check-access (patient principal) (accessor principal))
    (has-access patient accessor)
)

;; Get audit log entry
(define-read-only (get-audit-log (log-id uint))
    (map-get? audit-log { log-id: log-id })
)

;; Get current counters (admin only)
(define-read-only (get-system-stats)
    (if (is-eq tx-sender CONTRACT-OWNER)
        (ok {
            next-result-id: (var-get next-result-id),
            next-provider-id: (var-get next-provider-id),
            next-log-id: (var-get next-log-id)
        })
        ERR-NOT-AUTHORIZED
    )
)

;; title: health-oracle
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

