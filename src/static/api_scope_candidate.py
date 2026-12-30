"""Auditable development policy, NOT a frozen production taxonomy or intent labeler.

Exact owners and method names are deliberate. Unknown related signatures are
review items, not assumed negative. Full descriptors remain in the audit ledger.
"""
from dataclasses import dataclass

VERSION = 'api-scope-development-1'
DOC = 'https://developer.android.com/reference/'
GMS = 'https://developers.google.com/android/reference/'


@dataclass(frozen=True)
class Decision:
    role: str
    category: str
    reason: str


def decide(cls, method, descriptor='', historical=''):
    """Classify an invocation's operational role, never its intent."""
    def d(role, category, reason):
        return Decision(role, category, reason)
    if cls == 'android.util.Base64':
        return d('context', 'encoding', 'Encoding/decoding is not encryption or a sensitive source by itself.')
    if cls == 'android.telephony.SmsManager':
        if method in {'sendTextMessage','sendMultipartTextMessage','sendDataMessage','sendMultimediaMessage',
                      'sendTextMessageWithoutPersisting','sendMultipartTextMessageWithoutPersisting',
                      'sendStoredTextMessage','sendStoredMultipartTextMessage','downloadMultimediaMessage'}:
            return d('operation','sms','Message transmission/retrieval capability; inspect actual recipient/content/purpose.')
        if method in {'getDefault','getSmsManagerForSubscriptionId','<init>'}:
            return d('setup','sms','Manager creation, not message transmission.')
        if method in {'divideMessage','getSubscriptionId','getCarrierConfigValues'}:
            return d('context','sms','Message formatting or manager metadata.')
    if cls == 'android.telephony.SmsMessage' and method == 'createFromPdu':
        return d('operation','sms','Interpret message contents supplied to the parser; not proof of inbox access.')
    if cls == 'android.provider.Telephony$Sms$Intents' and method == 'getMessagesFromIntent':
        return d('operation','sms','Read SMS objects carried by the supplied Intent.')
    if cls == 'android.provider.Telephony$Sms' and method == 'getDefaultSmsPackage':
        return d('context','sms','Default-handler package lookup, not message contents.')
    if cls == 'android.telephony.TelephonyManager':
        if method in {'getDeviceId','getImei','getMeid','getSubscriberId','getLine1Number','getSimSerialNumber'}:
            return d('operation','telephony_id','Identifier/phone-number access; overloads retained separately.')
        if method in {'getSimOperator','getSimOperatorName','getNetworkOperator','getNetworkOperatorName'}:
            return d('context','telephony_context','Carrier code/name, not a unique device/subscriber identifier.')
        if method in {'getNeighboringCellInfo','getCellLocation','getAllCellInfo','requestCellInfoUpdate'}:
            return d('operation','location','Cell information belongs to location-related observations, not device serial IDs.')
        if method in {'listen','registerTelephonyCallback'}:
            return d('conditional','telephony_events','Inspect event flags/callback type; registration can include nonsensitive events or unregistration.')
    if cls == 'android.os.Build' and method == 'getSerial':
        return d('operation','device_id','Device serial access.')
    if cls == 'com.google.android.gms.ads.identifier.AdvertisingIdClient$Info' and method == 'getId':
        return d('operation','advertising_id','Read advertising identifier; API identity alone does not prove tracking purpose.')
    if cls == 'android.provider.Settings$Secure' and method == 'getString':
        return d('conditional','settings_key','Inspect key: android_id differs from configuration settings; no blanket sensitive classification.')
    if cls == 'android.provider.CallLog$Calls' and method == 'getLastOutgoingCall':
        return d('operation','call_log','Read last outgoing-call number through a framework helper.')
    if cls == 'android.provider.ContactsContract$Contacts' and method in {'openContactPhotoInputStream','lookupContact'}:
        return d('operation','contacts','Resolver-backed contact lookup/photo read; preserve overload and arguments.')
    if cls == 'android.location.LocationManager' and method in {'getLastKnownLocation','getCurrentLocation',
            'requestLocationUpdates','requestSingleUpdate','addProximityAlert'}:
        return d('operation','location','Location read or subscription/proximity capability.')
    if cls == 'com.google.android.gms.location.FusedLocationProviderClient' and method in {
            'getLastLocation','getCurrentLocation','requestLocationUpdates'}:
        return d('operation','location','Documented fused-location read/subscription.')
    if cls == 'android.location.Location' and method in {'getLatitude','getLongitude'}:
        return d('operation','location','Coordinate read from an object; may be cached/synthetic, not necessarily current device location.')
    if cls == 'android.hardware.Camera' and method in {'open','takePicture'}:
        return d('operation','camera','Open camera resource or request image capture.')
    if cls == 'android.hardware.camera2.CameraManager' and method == 'openCamera':
        return d('operation','camera','Open camera resource.')
    if cls == 'android.hardware.camera2.CameraCaptureSession' and method in {
            'capture','captureBurst','captureSingleRequest','captureBurstRequests','setRepeatingRequest',
            'setRepeatingBurst','setSingleRepeatingRequest','setRepeatingBurstRequests'}:
        return d('operation','camera','Submit image capture request(s).')
    if cls.startswith('android.hardware.camera2.'):
        if method in {'get','getRequest','getTag','getPhysicalCameraIds'}:
            return d('conditional','camera_metadata','Inspect key/value; capture metadata can include location. Do not equate with image capture.')
        if method in {'<init>','createCaptureRequest','createReprocessCaptureRequest','createCaptureSession',
                'createCaptureSessionByOutputConfigurations','createReprocessableCaptureSession',
                'createReprocessableCaptureSessionByConfigurations','createConstrainedHighSpeedCaptureSession',
                'set','build','addTarget','removeTarget','setTag'} or method.startswith(('set','enable')):
            return d('setup','camera','Session/request/parameter setup, not a capture instruction.')
        if method in {'close','stopRepeating','abortCaptures','hashCode','equals','toString','printStackTrace',
                      'registerAvailabilityCallback','unregisterAvailabilityCallback','writeImage'} or method.startswith(('on','get','is','remove','add')):
            return d('context','camera','Lifecycle, availability, hardware metadata or output handling; retain as context.')
    if cls == 'android.media.MediaRecorder' and method == 'setAudioSource':
        return d('setup','audio','Select input source; does not start recording.')
    if cls == 'android.media.MediaRecorder' and method == 'start':
        return d('conditional','recording','Audio versus video requires prior source configuration, not name alone.')
    if cls == 'android.media.AudioRecord':
        if method in {'read','startRecording'}:
            return d('operation','audio','Read audio or begin acquisition.')
        if method == '<init>' or method.startswith('set'):
            return d('setup','audio','Recorder allocation/configuration, not reading microphone samples.')
        if method in {'release','stop','registerAudioRecordingCallback','unregisterAudioRecordingCallback'} or method.startswith(('get','is')):
            return d('context','audio','State/format/routing/lifecycle information.')
    if cls == 'android.media.AudioRecord$Builder':
        return d('setup','audio','Recorder builder configuration, not microphone sample read.')
    if cls == 'android.media.AudioRecordingConfiguration':
        return d('context','audio','Separate metadata class incorrectly admitted by a lexical prefix.')
    if cls in {'javax.crypto.Cipher','javax.crypto.Mac','java.security.MessageDigest'}:
        if method in {'update','doFinal','digest','wrap','unwrap','updateAAD'}:
            return d('operation','crypto','Cryptographic/digest transformation; application purpose still requires data/consumer evidence.')
        if method in {'getInstance','init','<init>'}:
            return d('setup','crypto','Primitive selection/key setup, not the data transformation itself.')
        if method in {'clone','reset','isEqual'} or method.startswith('get'):
            return d('context','crypto','Primitive metadata/state or byte comparison.')
    if cls in {'javax.crypto.CipherInputStream','javax.crypto.CipherOutputStream'}:
        if method in {'read','write'}:
            return d('operation','crypto','Explicit cipher-stream read/write; separately reviewed owner, not accidental prefix matching.')
        if method == '<init>':
            return d('setup','crypto','Bind cipher to stream.')
        if method in {'close','flush','available','mark','markSupported','reset','skip'}:
            return d('conditional','crypto_stream','Stream finalization/buffering may execute cipher logic; inspect before denominator freeze.')
    if cls in {'dalvik.system.DexClassLoader','dalvik.system.PathClassLoader','dalvik.system.BaseDexClassLoader',
               'dalvik.system.InMemoryDexClassLoader'} and method in {'<init>','loadClass','findClass'}:
        return d('operation','dynamic_load','Class-loading capability; constructors with code paths are deliberate eligible exceptions.')
    if cls == 'java.lang.Class' and method == 'forName':
        return d('operation','reflection_resolve','Class lookup/possible initialization, not proof of external payload loading.')
    if cls == 'java.lang.reflect.Method' and method == 'invoke':
        return d('operation','reflection_invoke','Reflective dispatch; resolve target where possible, never infer maliciousness from reflection.')
    if (cls == 'java.lang.Runtime' and method == 'exec') or (cls == 'java.lang.ProcessBuilder' and method == 'start'):
        return d('operation','exec','Process execution capability; actual command and caller determine purpose.')
    if cls == 'android.content.pm.PackageManager' and method in {'getInstalledPackages','getInstalledApplications','queryIntentActivities'}:
        return d('operation','app_inventory','Package/app/intent-handler visibility; queryIntentActivities is not a full installed-app inventory.')
    if cls == 'android.app.ActivityManager' and method == 'getRunningAppProcesses':
        return d('operation','app_inventory','Visible running-process information, not an exhaustive installed-app list.')
    if (cls == 'android.accessibilityservice.AccessibilityService' and method == 'performGlobalAction') or (
            cls == 'android.view.accessibility.AccessibilityNodeInfo' and method == 'performAction'):
        return d('operation','accessibility','Accessibility action capability.')
    if cls in {'android.content.ClipboardManager','android.text.ClipboardManager'} and method in {'getPrimaryClip','getText'}:
        return d('operation','clipboard','Read current clipboard content; legacy owner explicitly included.')
    if cls == 'android.content.ClipboardManager' and method in {'getPrimaryClipDescription','hasPrimaryClip','hasText'}:
        return d('context','clipboard_metadata','Description/presence query, not equivalent to reading clipboard content.')
    if cls == 'android.service.notification.NotificationListenerService':
        if method in {'getActiveNotifications','getSnoozedNotifications'}:
            return d('operation','notification_listen','Retrieve notification contents visible to the listener.')
        if method in {'cancelNotification','cancelAllNotifications','cancelNotifications','snoozeNotification'}:
            return d('operation','notification_control','Notification control, separate from reading notification content.')
        if method in {'<init>','onCreate','onDestroy','onBind','getSystemService','getApplicationContext','getSharedPreferences'}:
            return d('context','notification_listen','Service construction/lifecycle or inherited Context helper, not notification access.')
    if cls == 'android.content.ContentResolver' and method in {'query','insert','update','delete','openInputStream',
            'openOutputStream','openFileDescriptor','openAssetFileDescriptor','openTypedAssetFileDescriptor'}:
        return d('conditional','provider_uri','Need actual URI argument and access mode; not every provider contains sensitive data.')
    if historical:
        return d('review', historical, 'Historical match without an explicit reviewed operation decision; retain in review queue.')
    return d('out_of_review_scope','', 'Not reviewed by this finite candidate catalog; not a verified negative.')


# One entry for each original rule, indexed without changing the original file.
RULE_ACTIONS = [
 ('split_operations','SmsManager', 'Separate send/read operations from getDefault and divideMessage.'),
 ('retain_exact','SmsMessage', 'PDU parsing; inspect the supplied message, not assumed inbox access.'),
 ('split_and_add_uri','Telephony.Sms', 'Nested classes use $ in DEX; provider access needs URI evidence.'),
 *[('retain_exact','TelephonyManager', 'Identifier/number API: exact method name; preserve all overloads.') for _ in range(6)],
 ('move_to_context','TelephonyManager','SIM carrier code/name is not a unique subscriber ID.'),
 ('move_to_context','TelephonyManager','Network carrier code/name is not a unique device ID.'),
 ('parameter_review','TelephonyManager','Event flags/callback decide scope; LISTEN_NONE is unregistration.'),
 ('add_uri_attribution','CallLog','Contract constants are fields, not calls; query URI must be traced.'),
 ('split_and_add_uri','ContactsContract','Separate resolver-backed helpers, URI construction, and provider reads.'),
 ('retain_and_expand','LocationManager','Add getCurrentLocation and requestSingleUpdate; retain cached-location distinction.'),
 ('retain_and_expand','LocationManager','Add documented fused-location subscriptions, callbacks separately.'),
 ('retain_exact','LocationManager','Proximity-monitoring setup is a location capability.'),
 ('retain_exact','Location','Read coordinate from object, not proof of fresh device acquisition.'),
 ('retain_exact','Location','Read coordinate from object, not proof of fresh device acquisition.'),
 ('retain_exact','Camera','Camera resource open is explicitly in scope.'),
 ('retain_exact','Camera','Image-capture request; callbacks are separate evidence.'),
 ('enumerate_package','camera2','Package wildcard mixes capture, configuration, callbacks, metadata and cleanup.'),
 ('move_to_setup','MediaRecorder','setAudioSource configures source; start needs audio/video parameter evidence.'),
 ('split_and_bound_owner','AudioRecord','Separate read/start, setup, status and cleanup; AudioRecordingConfiguration is a different class.'),
 ('split_and_bound_owner','Cipher','Separate transformations from factory/init; explicitly review cipher streams.'),
 ('split_operations','Mac','Separate update/doFinal from getInstance/init/metadata.'),
 ('replace_factory_only','MessageDigest','getInstance is setup; update/digest are missing transformations.'),
 ('move_to_context','Base64','Encoding is not cryptography by itself.'),
 ('move_to_context','Base64','Decoding is not cryptography by itself.'),
 *[('enumerate_loader','DexClassLoader','Retain constructor/path and loadClass/findClass capabilities; no blanket constructor exclusion.') for _ in range(3)],
 ('split_subtype','Class','Class resolution/initialization differs from external dynamic payload loading.'),
 ('split_subtype','Method','Reflective invocation differs from dynamic code loading; record target evidence.'),
 ('retain_exact','Runtime','Inspect command and parameters; capability alone is not abuse.'),
 ('retain_exact','ProcessBuilder','Inspect command and parameters; capability alone is not abuse.'),
 ('retain_exact','Build','Device serial API; static invocation does not prove runtime success.'),
 ('move_to_location','TelephonyManager','Neighboring cell information is location-related, not a serial identifier.'),
 ('retain_exact','PackageManager','Installed-package visibility depends on platform/permissions.'),
 ('retain_exact','PackageManager','Installed-app visibility depends on platform/permissions.'),
 ('retain_with_subtype','PackageManager','Matching activity handlers are not the entire installed-app list.'),
 ('retain_with_subtype','ActivityManager','Running-process visibility is not a full installed-app list.'),
 ('retain_exact','AccessibilityService','Global accessibility action; inspect action/purpose.'),
 ('retain_exact','AccessibilityNodeInfo','Node action; inspect action/purpose.'),
 ('bound_method_name','ClipboardManager','getPrimaryClipDescription is metadata, distinct from getPrimaryClip.'),
 ('retain_and_expand','ClipboardManager','Include legacy android.text.ClipboardManager.getText explicitly.'),
 ('split_operations_callbacks','NotificationListenerService','Exclude inherited/lifecycle helpers; enumerate retrieval/control and separately index callback delivery.'),
]

SOURCE_PATHS = {
 'SmsManager':'android/telephony/SmsManager','SmsMessage':'android/telephony/SmsMessage',
 'Telephony.Sms':'android/provider/Telephony.Sms','TelephonyManager':'android/telephony/TelephonyManager',
 'CallLog':'android/provider/CallLog.Calls','ContactsContract':'android/provider/ContactsContract.Contacts',
 'LocationManager':'android/location/LocationManager','Location':'android/location/Location',
 'Camera':'android/hardware/Camera','camera2':'android/hardware/camera2/CameraCaptureSession',
 'MediaRecorder':'android/media/MediaRecorder','AudioRecord':'android/media/AudioRecord',
 'Cipher':'javax/crypto/Cipher','Mac':'javax/crypto/Mac','MessageDigest':'java/security/MessageDigest',
 'Base64':'android/util/Base64','DexClassLoader':'dalvik/system/DexClassLoader',
 'Class':'java/lang/Class','Method':'java/lang/reflect/Method','Runtime':'java/lang/Runtime',
 'ProcessBuilder':'java/lang/ProcessBuilder','Build':'android/os/Build',
 'PackageManager':'android/content/pm/PackageManager','ActivityManager':'android/app/ActivityManager',
 'AccessibilityService':'android/accessibilityservice/AccessibilityService',
 'AccessibilityNodeInfo':'android/view/accessibility/AccessibilityNodeInfo',
 'ClipboardManager':'android/content/ClipboardManager',
 'NotificationListenerService':'android/service/notification/NotificationListenerService',
}
