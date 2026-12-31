package api_client

import coreerrors "github.com/bhangun/iket/pkg/core/errors"

// Governed Iket management API error codes.
const (
	CodeInternalError                 = coreerrors.CodeInternalError
	CodeConfigNotFound                = coreerrors.CodeConfigNotFound
	CodeConfigNotAvailable            = coreerrors.CodeConfigNotAvailable
	CodeConfigInvalid                 = coreerrors.CodeConfigInvalid
	CodeConfigInvalidFormat           = coreerrors.CodeConfigInvalidFormat
	CodeConfigError                   = coreerrors.CodeConfigError
	CodeRouteNotFound                 = coreerrors.CodeRouteNotFound
	CodeRouteInvalid                  = coreerrors.CodeRouteInvalid
	CodeRouteAlreadyExists            = coreerrors.CodeRouteAlreadyExists
	CodeRouteError                    = coreerrors.CodeRouteError
	CodeServiceNotFound               = coreerrors.CodeServiceNotFound
	CodeServiceInvalid                = coreerrors.CodeServiceInvalid
	CodePluginNotFound                = coreerrors.CodePluginNotFound
	CodePluginConfigNotFound          = coreerrors.CodePluginConfigNotFound
	CodePluginUnsupported             = coreerrors.CodePluginUnsupported
	CodePluginError                   = coreerrors.CodePluginError
	CodeManagementExtensionNotFound   = coreerrors.CodeManagementExtensionNotFound
	CodeClientNotFound                = coreerrors.CodeClientNotFound
	CodeClientInvalid                 = coreerrors.CodeClientInvalid
	CodeClientAlreadyExists           = coreerrors.CodeClientAlreadyExists
	CodeCertificateNotFound           = coreerrors.CodeCertificateNotFound
	CodeCertificateInvalidPayload     = coreerrors.CodeCertificateInvalidPayload
	CodeCertificatePEMInvalid         = coreerrors.CodeCertificatePEMInvalid
	CodeCSRInvalid                    = coreerrors.CodeCSRInvalid
	CodeEnrollmentRequestInvalid      = coreerrors.CodeEnrollmentRequestInvalid
	CodeEnrollmentTokenNotFound       = coreerrors.CodeEnrollmentTokenNotFound
	CodeEnrollmentTokenInvalid        = coreerrors.CodeEnrollmentTokenInvalid
	CodeEnrollmentTokenInvalidPayload = coreerrors.CodeEnrollmentTokenInvalidPayload
	CodeEnrollmentTokenExpired        = coreerrors.CodeEnrollmentTokenExpired
	CodeEnrollmentTokenAlreadyUsed    = coreerrors.CodeEnrollmentTokenAlreadyUsed
	CodeEnrollmentTokenLimitReached   = coreerrors.CodeEnrollmentTokenLimitReached
	CodeProposalNotFound              = coreerrors.CodeProposalNotFound
	CodeProposalNotAvailable          = coreerrors.CodeProposalNotAvailable
	CodeProposalStateConflict         = coreerrors.CodeProposalStateConflict
	CodeProposalVerificationFailed    = coreerrors.CodeProposalVerificationFailed
	CodeRevisionNotFound              = coreerrors.CodeRevisionNotFound
	CodeRevisionConfigMissing         = coreerrors.CodeRevisionConfigMissing
	CodeNotificationDeliveryNotFound  = coreerrors.CodeNotificationDeliveryNotFound
	CodeBackupNotFound                = coreerrors.CodeBackupNotFound
	CodeValidationFailed              = coreerrors.CodeValidationFailed
	CodeValidationError               = coreerrors.CodeValidationError
	CodeRequiredFieldMissing          = coreerrors.CodeRequiredFieldMissing
	CodeRequestBodyTooLarge           = coreerrors.CodeRequestBodyTooLarge
	CodeUnsupportedMediaType          = coreerrors.CodeUnsupportedMediaType
	CodeAuthenticationRequired        = coreerrors.CodeAuthenticationRequired
	CodeUnauthorized                  = coreerrors.CodeUnauthorized
	CodePermissionDenied              = coreerrors.CodePermissionDenied
	CodeForbidden                     = coreerrors.CodeForbidden
	CodeConflict                      = coreerrors.CodeConflict
	CodeCanaryConfigInvalid           = coreerrors.CodeCanaryConfigInvalid
	CodeCanaryStateConflict           = coreerrors.CodeCanaryStateConflict
	CodeRateLimitExceeded             = coreerrors.CodeRateLimitExceeded
	CodeServiceUnavailable            = coreerrors.CodeServiceUnavailable
	CodeFeatureNotSupported           = coreerrors.CodeFeatureNotSupported
	CodeUpstreamError                 = coreerrors.CodeUpstreamError
)
