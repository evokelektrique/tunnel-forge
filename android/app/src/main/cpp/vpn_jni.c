/*
 * JNI surface for Kotlin VpnBridge: explicit registration avoids package-coupled
 * Java_* symbol names. Every jstring is converted with GetStringUTFChars and released on all paths.
 */
#include "engine.h"
#include "esp_udp.h"
#include "gvisor_bridge.h"
#include "ike_cert.h"

#include <android/log.h>
#include <mbedtls/platform_util.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "tunnel_engine"
#define VPN_BRIDGE_CLASS "io/github/evokelektrique/tunnelforge/VpnBridge"
#define NATIVE_TUNNEL_CONFIG_CLASS "io/github/evokelektrique/tunnelforge/NativeTunnelConfig"
#define NATIVE_NEGOTIATED_TUNNEL_CLASS "io/github/evokelektrique/tunnelforge/NativeNegotiatedTunnel"
#define NATIVE_NEGOTIATED_CTOR_SIG "(IZZ[I[I[I[BI[B[BI[BIIII)V"
#define GVISOR_STATS_COUNT 20
#define GVISOR_STACK_IO_BUF_BYTES 32768u

static void throw_io_exception(JNIEnv *env, const char *message) {
  jclass clazz = (*env)->FindClass(env, "java/io/IOException");
  if (clazz != NULL) {
    (*env)->ThrowNew(env, clazz, message);
    (*env)->DeleteLocalRef(env, clazz);
  }
}

static jstring get_string_field(JNIEnv *env, jclass cls, jobject obj, const char *name) {
  if ((*env)->ExceptionCheck(env))
    return NULL;
  jfieldID fid = (*env)->GetFieldID(env, cls, name, "Ljava/lang/String;");
  if (fid == NULL || (*env)->ExceptionCheck(env))
    return NULL;
  return (jstring)(*env)->GetObjectField(env, obj, fid);
}

static jint get_int_field(JNIEnv *env, jclass cls, jobject obj, const char *name) {
  if ((*env)->ExceptionCheck(env))
    return 0;
  jfieldID fid = (*env)->GetFieldID(env, cls, name, "I");
  if (fid == NULL || (*env)->ExceptionCheck(env))
    return 0;
  return (*env)->GetIntField(env, obj, fid);
}

static jboolean get_bool_field(JNIEnv *env, jclass cls, jobject obj, const char *name) {
  if ((*env)->ExceptionCheck(env))
    return JNI_FALSE;
  jfieldID fid = (*env)->GetFieldID(env, cls, name, "Z");
  if (fid == NULL || (*env)->ExceptionCheck(env))
    return JNI_FALSE;
  return (*env)->GetBooleanField(env, obj, fid);
}

static const char *get_utf_chars_safe(JNIEnv *env, jstring jstr) {
  if (jstr == NULL || (*env)->ExceptionCheck(env))
    return NULL;
  return (*env)->GetStringUTFChars(env, jstr, NULL);
}

static jintArray new_ipv4_int_array(JNIEnv *env, const uint8_t bytes[4]) {
  jintArray arr = (*env)->NewIntArray(env, 4);
  if (arr != NULL) {
    jint tmp[4] = {(jint)bytes[0], (jint)bytes[1], (jint)bytes[2], (jint)bytes[3]};
    (*env)->SetIntArrayRegion(env, arr, 0, 4, tmp);
  }
  return arr;
}

static jbyteArray new_byte_array_copy(JNIEnv *env, const uint8_t *bytes, jsize len) {
  jbyteArray arr = (*env)->NewByteArray(env, len);
  if (arr != NULL) {
    (*env)->SetByteArrayRegion(env, arr, 0, len, (const jbyte *)bytes);
  }
  return arr;
}

static jobject build_negotiated_result(JNIEnv *env, const tunnel_negotiated_t *neg) {
  jclass res_cls = (*env)->FindClass(env, NATIVE_NEGOTIATED_TUNNEL_CLASS);
  if (res_cls == NULL)
    return NULL;
  jmethodID ctor = (*env)->GetMethodID(env, res_cls, "<init>", NATIVE_NEGOTIATED_CTOR_SIG);
  if (ctor == NULL) {
    (*env)->DeleteLocalRef(env, res_cls);
    return NULL;
  }
  jintArray client_v4 = new_ipv4_int_array(env, neg->client_ipv4);
  jintArray dns1_v4 = new_ipv4_int_array(env, neg->dns_primary_ipv4);
  jintArray dns2_v4 = new_ipv4_int_array(env, neg->dns_secondary_ipv4);
  jbyteArray client_v6 = new_byte_array_copy(env, neg->client_ipv6, 16);
  jbyteArray dns1_v6 = new_byte_array_copy(env, neg->dns_primary_ipv6, 16);
  jbyteArray dns2_v6 = new_byte_array_copy(env, neg->dns_secondary_ipv6, 16);
  jbyteArray peer_ip = new_byte_array_copy(env, neg->peer_ip, 16);

  jobject result = NULL;
  if (client_v4 != NULL && dns1_v4 != NULL && dns2_v4 != NULL && client_v6 != NULL && dns1_v6 != NULL &&
      dns2_v6 != NULL && peer_ip != NULL) {
    result = (*env)->NewObject(env, res_cls, ctor, (jint)neg->exit_code, neg->have_ipv4 ? JNI_TRUE : JNI_FALSE,
                               neg->have_ipv6 ? JNI_TRUE : JNI_FALSE, client_v4, dns1_v4, dns2_v4, client_v6,
                               (jint)neg->client_ipv6_prefix_len, dns1_v6, dns2_v6, (jint)neg->peer_ip_af, peer_ip,
                               (jint)neg->negotiated_mtu, (jint)neg->failure_kind, (jint)neg->failure_code,
                               (jint)neg->failure_general_error);
  }
  if (client_v4 != NULL)
    (*env)->DeleteLocalRef(env, client_v4);
  if (dns1_v4 != NULL)
    (*env)->DeleteLocalRef(env, dns1_v4);
  if (dns2_v4 != NULL)
    (*env)->DeleteLocalRef(env, dns2_v4);
  if (client_v6 != NULL)
    (*env)->DeleteLocalRef(env, client_v6);
  if (dns1_v6 != NULL)
    (*env)->DeleteLocalRef(env, dns1_v6);
  if (dns2_v6 != NULL)
    (*env)->DeleteLocalRef(env, dns2_v6);
  if (peer_ip != NULL)
    (*env)->DeleteLocalRef(env, peer_ip);
  (*env)->DeleteLocalRef(env, res_cls);
  return result;
}

static jobject native_negotiate(JNIEnv *env, jclass clazz, jobject jcfg) {
  (void)clazz;
  tunnel_negotiated_t neg;
  memset(&neg, 0, sizeof(neg));
  neg.exit_code = TUNNEL_EXIT_BAD_ARGS;
  if (jcfg == NULL) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "nativeNegotiate: null config");
    return build_negotiated_result(env, &neg);
  }

  jclass cfg_cls = (*env)->FindClass(env, NATIVE_TUNNEL_CONFIG_CLASS);
  if (cfg_cls == NULL || (*env)->ExceptionCheck(env)) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "nativeNegotiate: FindClass failed for %s",
                        NATIVE_TUNNEL_CONFIG_CLASS);
    if (cfg_cls != NULL)
      (*env)->DeleteLocalRef(env, cfg_cls);
    return NULL;
  }

  /* Pin all JNI string buffers upfront so cleanup releases every non-null pointer uniformly. */
  jstring jserver = get_string_field(env, cfg_cls, jcfg, "server");
  jstring juser = get_string_field(env, cfg_cls, jcfg, "user");
  jstring jpassword = get_string_field(env, cfg_cls, jcfg, "password");
  jstring jpsk = get_string_field(env, cfg_cls, jcfg, "psk");
  jstring jpptp_helper = get_string_field(env, cfg_cls, jcfg, "pptpHelperPath");
  jstring jl2tp_helper = get_string_field(env, cfg_cls, jcfg, "l2tpHelperPath");
  jstring jbind_iface = get_string_field(env, cfg_cls, jcfg, "bindInterface");
  jstring jbind_iface_v6 = get_string_field(env, cfg_cls, jcfg, "bindInterfaceV6");
  jstring jclient_cert = get_string_field(env, cfg_cls, jcfg, "clientCertPem");
  jstring jclient_key = get_string_field(env, cfg_cls, jcfg, "clientKeyPem");
  jstring jca_cert = get_string_field(env, cfg_cls, jcfg, "caCertPem");

  const char *server = get_utf_chars_safe(env, jserver);
  const char *user = get_utf_chars_safe(env, juser);
  const char *password = get_utf_chars_safe(env, jpassword);
  const char *psk = get_utf_chars_safe(env, jpsk);
  const char *pptp_helper = get_utf_chars_safe(env, jpptp_helper);
  const char *l2tp_helper = get_utf_chars_safe(env, jl2tp_helper);
  const char *bind_iface = get_utf_chars_safe(env, jbind_iface);
  const char *bind_iface_v6 = get_utf_chars_safe(env, jbind_iface_v6);
  const char *client_cert = get_utf_chars_safe(env, jclient_cert);
  const char *client_key = get_utf_chars_safe(env, jclient_key);
  const char *ca_cert = get_utf_chars_safe(env, jca_cert);

  /* Bail before touching tunnel_negotiate if required strings failed or JNI threw. */
  if ((*env)->ExceptionCheck(env)) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "nativeNegotiate: JNI exception reading config fields");
    goto cleanup;
  }
  if (server == NULL || user == NULL || password == NULL || psk == NULL) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "nativeNegotiate: invalid config fields");
    goto cleanup;
  }

  tunnel_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.server = server;
  cfg.user = user;
  cfg.password = password;
  cfg.psk = psk;
  cfg.tun_mtu = (int)get_int_field(env, cfg_cls, jcfg, "tunMtu");
  cfg.protocol = (int)get_int_field(env, cfg_cls, jcfg, "protocol");
  cfg.ppp_auth = (int)get_int_field(env, cfg_cls, jcfg, "pppAuth");
  cfg.mppe_mode = (int)get_int_field(env, cfg_cls, jcfg, "mppeMode");
  cfg.lcp_extensions_mode = (int)get_int_field(env, cfg_cls, jcfg, "lcpExtensionsMode");
  cfg.sw_compression_mode = (int)get_int_field(env, cfg_cls, jcfg, "swCompressionMode");
  cfg.multilink_mode = (int)get_int_field(env, cfg_cls, jcfg, "multilinkMode");
  cfg.disable_ipv6 = get_bool_field(env, cfg_cls, jcfg, "disableIpv6") == JNI_TRUE ? 1 : 0;
  cfg.socket_protection_enabled = get_bool_field(env, cfg_cls, jcfg, "socketProtectionEnabled") == JNI_TRUE ? 1 : 0;
  cfg.pptp_helper_path = pptp_helper;
  cfg.l2tp_helper_path = l2tp_helper;
  cfg.bind_iface = bind_iface;
  cfg.bind_iface_v6 = bind_iface_v6;
  cfg.l2tp_use_root = get_bool_field(env, cfg_cls, jcfg, "l2tpUseRoot") == JNI_TRUE ? 1 : 0;
  cfg.l2tp_v3_ip_encap = get_bool_field(env, cfg_cls, jcfg, "l2tpV3IpEncap") == JNI_TRUE ? 1 : 0;
  cfg.ipsec_auth_mode = (int)get_int_field(env, cfg_cls, jcfg, "ipsecAuthMode");
  cfg.client_cert_pem = client_cert;
  cfg.client_key_pem = client_key;
  cfg.ca_cert_pem = ca_cert;
  cfg.has_custom_ca = get_bool_field(env, cfg_cls, jcfg, "hasCustomCa") == JNI_TRUE ? 1 : 0;
  cfg.verify_server_cert = get_bool_field(env, cfg_cls, jcfg, "verifyServerCert") == JNI_TRUE ? 1 : 0;

  /* Guard against pending JNI exceptions from primitive reads before entering C logic. */
  if (!(*env)->ExceptionCheck(env)) {
    (void)tunnel_negotiate(&cfg, &neg);
  }

cleanup:
  /* Always release UTF chars before deleting local refs so JNI tables stay balanced. */
  if (server != NULL)
    (*env)->ReleaseStringUTFChars(env, jserver, server);
  if (user != NULL)
    (*env)->ReleaseStringUTFChars(env, juser, user);
  if (password != NULL)
    (*env)->ReleaseStringUTFChars(env, jpassword, password);
  if (psk != NULL)
    (*env)->ReleaseStringUTFChars(env, jpsk, psk);
  if (pptp_helper != NULL)
    (*env)->ReleaseStringUTFChars(env, jpptp_helper, pptp_helper);
  if (l2tp_helper != NULL)
    (*env)->ReleaseStringUTFChars(env, jl2tp_helper, l2tp_helper);
  if (bind_iface != NULL)
    (*env)->ReleaseStringUTFChars(env, jbind_iface, bind_iface);
  if (bind_iface_v6 != NULL)
    (*env)->ReleaseStringUTFChars(env, jbind_iface_v6, bind_iface_v6);
  if (client_cert != NULL)
    (*env)->ReleaseStringUTFChars(env, jclient_cert, client_cert);
  if (client_key != NULL)
    (*env)->ReleaseStringUTFChars(env, jclient_key, client_key);
  if (ca_cert != NULL)
    (*env)->ReleaseStringUTFChars(env, jca_cert, ca_cert);
  if (jserver != NULL)
    (*env)->DeleteLocalRef(env, jserver);
  if (juser != NULL)
    (*env)->DeleteLocalRef(env, juser);
  if (jpassword != NULL)
    (*env)->DeleteLocalRef(env, jpassword);
  if (jpsk != NULL)
    (*env)->DeleteLocalRef(env, jpsk);
  if (jpptp_helper != NULL)
    (*env)->DeleteLocalRef(env, jpptp_helper);
  if (jl2tp_helper != NULL)
    (*env)->DeleteLocalRef(env, jl2tp_helper);
  if (jbind_iface != NULL)
    (*env)->DeleteLocalRef(env, jbind_iface);
  if (jbind_iface_v6 != NULL)
    (*env)->DeleteLocalRef(env, jbind_iface_v6);
  if (jclient_cert != NULL)
    (*env)->DeleteLocalRef(env, jclient_cert);
  if (jclient_key != NULL)
    (*env)->DeleteLocalRef(env, jclient_key);
  if (jca_cert != NULL)
    (*env)->DeleteLocalRef(env, jca_cert);
  (*env)->DeleteLocalRef(env, cfg_cls);

  /* Return NULL when a Java exception is pending so JNI propagates instead of masking it. */
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  return build_negotiated_result(env, &neg);
}

static jintArray native_failure(JNIEnv *env, jclass clazz) {
  (void)clazz;
  int failure[3];
  tunnel_get_failure(failure);
  jint values[3] = {failure[0], failure[1], failure[2]};
  jintArray out = (*env)->NewIntArray(env, 3);
  if (out != NULL)
    (*env)->SetIntArrayRegion(env, out, 0, 3, values);
  return out;
}

static jstring native_normalize_private_key_pem(JNIEnv *env, jclass clazz, jbyteArray jraw_bytes, jstring jpassphrase,
                                                jintArray jout_status) {
  (void)clazz;
  int status = IKE_CERT_ERR_INVALID;
  jstring result = NULL;
  if (jraw_bytes == NULL)
    goto finish;
  jsize raw_len = (*env)->GetArrayLength(env, jraw_bytes);
  if ((*env)->ExceptionCheck(env) || raw_len <= 0 || raw_len > 65536)
    goto finish;

  jbyte *raw = (*env)->GetByteArrayElements(env, jraw_bytes, NULL);
  if (raw == NULL || (*env)->ExceptionCheck(env)) {
    if (raw != NULL)
      (*env)->ReleaseByteArrayElements(env, jraw_bytes, raw, JNI_ABORT);
    goto finish;
  }
  const char *passphrase = get_utf_chars_safe(env, jpassphrase);
  if (jpassphrase != NULL && (passphrase == NULL || (*env)->ExceptionCheck(env))) {
    if (passphrase != NULL)
      (*env)->ReleaseStringUTFChars(env, jpassphrase, passphrase);
    (*env)->ReleaseByteArrayElements(env, jraw_bytes, raw, JNI_ABORT);
    goto finish;
  }

  char *pem_out = (char *)malloc(16384u);
  if (pem_out != NULL) {
    status = ike_cert_normalize_private_key_pem((const uint8_t *)raw, (size_t)raw_len, passphrase, pem_out, 16384u);
    if (status == IKE_CERT_OK) {
      result = (*env)->NewStringUTF(env, pem_out);
      if (result == NULL || (*env)->ExceptionCheck(env)) {
        status = IKE_CERT_ERR_INVALID;
        result = NULL;
      }
    }
    mbedtls_platform_zeroize(pem_out, 16384u);
    free(pem_out);
  } else {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "nativeNormalizePrivateKeyPem: OOM allocating output buffer");
  }

  if (passphrase != NULL)
    (*env)->ReleaseStringUTFChars(env, jpassphrase, passphrase);
  (*env)->ReleaseByteArrayElements(env, jraw_bytes, raw, JNI_ABORT);

finish:
  if (!(*env)->ExceptionCheck(env) && jout_status != NULL && (*env)->GetArrayLength(env, jout_status) >= 1) {
    jint s = (jint)status;
    (*env)->SetIntArrayRegion(env, jout_status, 0, 1, &s);
  }
  if ((*env)->ExceptionCheck(env))
    return NULL;
  return result;
}

static jint native_start_loop(JNIEnv *env, jclass clazz, jint tun_fd) {
  (void)env;
  (void)clazz;
  return (jint)tunnel_run_loop(tun_fd);
}

static jint native_start_proxy_loop(JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  return (jint)tunnel_run_proxy_loop();
}

static jint native_wait_proxy_loop_ready(JNIEnv *env, jclass clazz, jint timeout_ms) {
  (void)env;
  (void)clazz;
  return (jint)tunnel_proxy_wait_loop_ready((int)timeout_ms);
}

static jlong native_gvisor_start(JNIEnv *env, jclass clazz, jintArray jclient_ipv4, jboolean jhas_ipv4,
                                 jbyteArray jclient_ipv6, jint jprefix_len, jboolean jhas_ipv6, jint mtu) {
  (void)clazz;
  uint8_t client_ipv4[4] = {0, 0, 0, 0};
  int has_ipv4 = (jhas_ipv4 == JNI_TRUE) ? 1 : 0;
  if (has_ipv4) {
    if (jclient_ipv4 == NULL || (*env)->GetArrayLength(env, jclient_ipv4) < 4)
      return -1;
    jint tmp[4];
    (*env)->GetIntArrayRegion(env, jclient_ipv4, 0, 4, tmp);
    for (int i = 0; i < 4; i++) {
      if (tmp[i] < 0 || tmp[i] > 255)
        return -1;
      client_ipv4[i] = (uint8_t)tmp[i];
    }
  }
  uint8_t client_ipv6[16] = {0};
  int has_ipv6 = (jhas_ipv6 == JNI_TRUE) ? 1 : 0;
  if (has_ipv6) {
    if (jclient_ipv6 == NULL || (*env)->GetArrayLength(env, jclient_ipv6) < 16)
      return -1;
    (*env)->GetByteArrayRegion(env, jclient_ipv6, 0, 16, (jbyte *)client_ipv6);
  }
  return (jlong)gvisor_bridge_start(client_ipv4, has_ipv4, client_ipv6, (int)jprefix_len, has_ipv6, (int)mtu);
}

static void native_gvisor_stop(JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  gvisor_bridge_stop();
}

static jlong native_gvisor_tcp_open_cancelable(JNIEnv *env, jclass clazz, jlong expected_gen, jlong open_id, jint af,
                                               jbyteArray jremote_ip, jint port, jint timeout_ms) {
  (void)clazz;
  if (expected_gen <= 0 || open_id <= 0 || jremote_ip == NULL || (af != 4 && af != 6) || port <= 0 || port > 65535)
    return -1;
  jsize rlen = (*env)->GetArrayLength(env, jremote_ip);
  jsize need = (af == 6) ? 16 : 4;
  if (rlen < need)
    return -1;
  uint8_t remote_ip[16] = {0};
  (*env)->GetByteArrayRegion(env, jremote_ip, 0, need, (jbyte *)remote_ip);
  return (jlong)gvisor_bridge_tcp_open_cancelable((int64_t)expected_gen, (int64_t)open_id, (int)af, remote_ip,
                                                  (uint16_t)port, (int)timeout_ms);
}

static jint native_gvisor_tcp_cancel_open(JNIEnv *env, jclass clazz, jlong expected_gen, jlong open_id) {
  (void)env;
  (void)clazz;
  return (jint)gvisor_bridge_tcp_cancel_open((int64_t)expected_gen, (int64_t)open_id);
}

static jbyteArray native_gvisor_tcp_read(JNIEnv *env, jclass clazz, jlong session_id, jint max_len, jint timeout_ms) {
  (void)clazz;
  if (session_id <= 0 || max_len <= 0)
    return NULL;
  uint8_t stack_buf[GVISOR_STACK_IO_BUF_BYTES];
  uint8_t *buf = ((size_t)max_len <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)max_len);
  if (buf == NULL)
    return NULL;
  ssize_t n = gvisor_bridge_tcp_read((int64_t)session_id, buf, (size_t)max_len, (int)timeout_ms);
  if (n <= 0) {
    if (buf != stack_buf)
      free(buf);
    if (n == 0)
      return (*env)->NewByteArray(env, 0);
    if (n == -4)
      return NULL;
    if (n == -5) {
      throw_io_exception(env, "gVisor TCP read failed: connection reset.");
    } else if (n == -2) {
      throw_io_exception(env, "gVisor TCP read failed: session closed locally.");
    } else {
      throw_io_exception(env, "gVisor TCP read failed: internal gVisor error.");
    }
    return NULL;
  }
  jbyteArray out = (*env)->NewByteArray(env, (jsize)n);
  if (out != NULL) {
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)buf);
  }
  if (buf != stack_buf)
    free(buf);
  return out;
}

static jint native_gvisor_tcp_write(JNIEnv *env, jclass clazz, jlong session_id, jbyteArray jbytes, jint offset,
                                    jint length, jint timeout_ms) {
  (void)clazz;
  if (session_id <= 0 || jbytes == NULL)
    return -1;
  jsize arr_len = (*env)->GetArrayLength(env, jbytes);
  if (offset < 0 || length < 0 || offset > arr_len || length > arr_len - offset)
    return -1;
  if (length == 0)
    return 0;
  uint8_t stack_buf[GVISOR_STACK_IO_BUF_BYTES];
  uint8_t *buf = ((size_t)length <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)length);
  if (buf == NULL)
    return -1;
  (*env)->GetByteArrayRegion(env, jbytes, offset, length, (jbyte *)buf);
  if ((*env)->ExceptionCheck(env)) {
    if (buf != stack_buf)
      free(buf);
    return -1;
  }
  ssize_t n = gvisor_bridge_tcp_write((int64_t)session_id, buf, (size_t)length, (int)timeout_ms);
  if (buf != stack_buf)
    free(buf);
  return (jint)n;
}

static jint native_gvisor_tcp_close_write(JNIEnv *env, jclass clazz, jlong session_id) {
  (void)env;
  (void)clazz;
  if (session_id <= 0)
    return -1;
  return (jint)gvisor_bridge_tcp_close_write((int64_t)session_id);
}

static void native_gvisor_tcp_close(JNIEnv *env, jclass clazz, jlong session_id) {
  (void)env;
  (void)clazz;
  if (session_id > 0)
    gvisor_bridge_tcp_close((int64_t)session_id);
}

static jlong native_gvisor_udp_open(JNIEnv *env, jclass clazz, jlong expected_gen, jint ip_family) {
  (void)env;
  (void)clazz;
  if (expected_gen <= 0 || (ip_family != 4 && ip_family != 6))
    return -1;
  return (jlong)gvisor_bridge_udp_open((int64_t)expected_gen, (int)ip_family);
}

static jint native_gvisor_udp_send_to(JNIEnv *env, jclass clazz, jlong handle, jstring jdst_ip, jint dst_port,
                                      jbyteArray jdata, jint offset, jint length, jint timeout_ms) {
  (void)clazz;
  if (handle <= 0 || jdst_ip == NULL || jdata == NULL || dst_port <= 0 || dst_port > 65535)
    return -1;
  jsize arr_len = (*env)->GetArrayLength(env, jdata);
  if (offset < 0 || length < 0 || offset > arr_len || length > arr_len - offset)
    return -1;
  const char *dst_ip = get_utf_chars_safe(env, jdst_ip);
  if (dst_ip == NULL)
    return -1;
  uint8_t stack_buf[GVISOR_STACK_IO_BUF_BYTES];
  uint8_t *buf = stack_buf;
  if (length > 0) {
    if ((size_t)length > sizeof(stack_buf)) {
      buf = (uint8_t *)malloc((size_t)length);
      if (buf == NULL) {
        (*env)->ReleaseStringUTFChars(env, jdst_ip, dst_ip);
        return -1;
      }
    }
    (*env)->GetByteArrayRegion(env, jdata, offset, length, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
      if (buf != stack_buf)
        free(buf);
      (*env)->ReleaseStringUTFChars(env, jdst_ip, dst_ip);
      return -1;
    }
  }
  int rc = gvisor_bridge_udp_send_to((int64_t)handle, dst_ip, (uint16_t)dst_port, length > 0 ? buf : NULL,
                                     (size_t)length, (int)timeout_ms);
  if (buf != stack_buf)
    free(buf);
  (*env)->ReleaseStringUTFChars(env, jdst_ip, dst_ip);
  return (jint)rc;
}

static jint native_gvisor_udp_recv_from(JNIEnv *env, jclass clazz, jlong handle, jbyteArray jout_buf,
                                        jobjectArray jout_src_ip, jintArray jout_src_port, jint timeout_ms) {
  (void)clazz;
  if (handle <= 0 || jout_buf == NULL)
    return -1;
  jsize max_len = (*env)->GetArrayLength(env, jout_buf);
  if (max_len <= 0)
    return -1;
  uint8_t stack_buf[GVISOR_STACK_IO_BUF_BYTES];
  uint8_t *buf = ((size_t)max_len <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)max_len);
  if (buf == NULL)
    return -1;
  char src_ip[64] = {0};
  int src_port = 0;
  int n = gvisor_bridge_udp_recv_from((int64_t)handle, buf, (size_t)max_len, src_ip, sizeof(src_ip), &src_port,
                                      (int)timeout_ms);
  if (n >= 0) {
    if (n > 0) {
      (*env)->SetByteArrayRegion(env, jout_buf, 0, (jsize)n, (const jbyte *)buf);
    }
    if (!(*env)->ExceptionCheck(env) && jout_src_ip != NULL && (*env)->GetArrayLength(env, jout_src_ip) >= 1) {
      jstring jip = (*env)->NewStringUTF(env, src_ip);
      if (jip != NULL) {
        (*env)->SetObjectArrayElement(env, jout_src_ip, 0, jip);
        (*env)->DeleteLocalRef(env, jip);
      }
    }
    if (!(*env)->ExceptionCheck(env) && jout_src_port != NULL && (*env)->GetArrayLength(env, jout_src_port) >= 1) {
      jint p = (jint)src_port;
      (*env)->SetIntArrayRegion(env, jout_src_port, 0, 1, &p);
    }
  }
  if (buf != stack_buf)
    free(buf);
  return (jint)n;
}

static jint native_gvisor_udp_close(JNIEnv *env, jclass clazz, jlong handle) {
  (void)env;
  (void)clazz;
  return (jint)gvisor_bridge_udp_close((int64_t)handle);
}

static jlongArray native_gvisor_stats(JNIEnv *env, jclass clazz) {
  (void)clazz;
  int64_t stats[GVISOR_STATS_COUNT] = {0};
  gvisor_bridge_stats(stats, GVISOR_STATS_COUNT);
  jlongArray out = (*env)->NewLongArray(env, GVISOR_STATS_COUNT);
  if (out == NULL)
    return NULL;
  jlong tmp[GVISOR_STATS_COUNT];
  for (int i = 0; i < GVISOR_STATS_COUNT; i++) {
    tmp[i] = (jlong)stats[i];
  }
  (*env)->SetLongArrayRegion(env, out, 0, GVISOR_STATS_COUNT, tmp);
  return out;
}

static jstring native_gvisor_open_diagnostics(JNIEnv *env, jclass clazz, jlong open_id) {
  (void)clazz;
  char buf[512];
  int n = gvisor_bridge_open_diagnostics((int64_t)open_id, buf, sizeof(buf));
  if (n <= 0)
    return (*env)->NewStringUTF(env, "");
  buf[sizeof(buf) - 1u] = '\0';
  return (*env)->NewStringUTF(env, buf);
}

static jint native_set_vpn_dns_intercept_ipv4(JNIEnv *env, jclass clazz, jstring jipv4) {
  (void)clazz;
  if (jipv4 == NULL)
    return (jint)tunnel_vpn_dns_set_intercept_ipv4(NULL);
  const char *ipv4 = (*env)->GetStringUTFChars(env, jipv4, NULL);
  if (ipv4 == NULL)
    return (jint)TUNNEL_EXIT_BAD_ARGS;
  int rc = tunnel_vpn_dns_set_intercept_ipv4(ipv4);
  (*env)->ReleaseStringUTFChars(env, jipv4, ipv4);
  return (jint)rc;
}

static jint native_set_vpn_dns_intercept_ipv6(JNIEnv *env, jclass clazz, jstring jipv6) {
  (void)clazz;
  if (jipv6 == NULL)
    return (jint)tunnel_vpn_dns_set_intercept_ipv6(NULL);
  const char *ipv6 = (*env)->GetStringUTFChars(env, jipv6, NULL);
  if (ipv6 == NULL)
    return (jint)TUNNEL_EXIT_BAD_ARGS;
  int rc = tunnel_vpn_dns_set_intercept_ipv6(ipv6);
  (*env)->ReleaseStringUTFChars(env, jipv6, ipv6);
  return (jint)rc;
}

static jbyteArray native_read_vpn_dns_query(JNIEnv *env, jclass clazz, jint max_len) {
  (void)clazz;
  if (max_len <= 0)
    return NULL;
  uint8_t *buf = (uint8_t *)malloc((size_t)max_len);
  if (buf == NULL)
    return NULL;
  ssize_t n = tunnel_vpn_dns_dequeue_query_wait(buf, (size_t)max_len, 50);
  if (n <= 0) {
    free(buf);
    return NULL;
  }
  jbyteArray out = (*env)->NewByteArray(env, (jsize)n);
  if (out != NULL) {
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)buf);
  }
  free(buf);
  return out;
}

static jint native_queue_vpn_dns_response(JNIEnv *env, jclass clazz, jbyteArray jpacket) {
  (void)clazz;
  if (jpacket == NULL)
    return (jint)TUNNEL_EXIT_BAD_ARGS;
  jsize len = (*env)->GetArrayLength(env, jpacket);
  if (len <= 0)
    return (jint)TUNNEL_EXIT_BAD_ARGS;
  jbyte *bytes = (*env)->GetByteArrayElements(env, jpacket, NULL);
  if (bytes == NULL)
    return (jint)TUNNEL_EXIT_BAD_ARGS;
  int rc = tunnel_vpn_dns_write_response_packet((const uint8_t *)bytes, (size_t)len);
  (*env)->ReleaseByteArrayElements(env, jpacket, bytes, JNI_ABORT);
  return (jint)rc;
}

static void native_stop_tunnel(JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  tunnel_loop_stop();
}

static void native_close_negotiated_session(JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  tunnel_close_pending_session();
}

static jboolean native_probe_root_access(JNIEnv *env, jclass clazz, jint timeout_ms) {
  (void)env;
  (void)clazz;
  return engine_probe_root_access((int)timeout_ms) ? JNI_TRUE : JNI_FALSE;
}

static int register_vpn_bridge(JNIEnv *env) {
  static const JNINativeMethod methods[] = {
      {"nativeFailure", "()[I", (void *)native_failure},
      {"nativeNegotiate", "(L" NATIVE_TUNNEL_CONFIG_CLASS ";)L" NATIVE_NEGOTIATED_TUNNEL_CLASS ";",
       (void *)native_negotiate},
      {"nativeNormalizePrivateKeyPem", "([BLjava/lang/String;[I)Ljava/lang/String;",
       (void *)native_normalize_private_key_pem},
      {"nativeStartLoop", "(I)I", (void *)native_start_loop},
      {"nativeStartProxyLoop", "()I", (void *)native_start_proxy_loop},
      {"nativeWaitProxyLoopReady", "(I)I", (void *)native_wait_proxy_loop_ready},
      {"nativeGvisorStart", "([IZ[BIZI)J", (void *)native_gvisor_start},
      {"nativeGvisorStop", "()V", (void *)native_gvisor_stop},
      {"nativeGvisorTcpOpenCancelable", "(JJI[BII)J", (void *)native_gvisor_tcp_open_cancelable},
      {"nativeGvisorTcpCancelOpen", "(JJ)I", (void *)native_gvisor_tcp_cancel_open},
      {"nativeGvisorTcpRead", "(JII)[B", (void *)native_gvisor_tcp_read},
      {"nativeGvisorTcpWrite", "(J[BIII)I", (void *)native_gvisor_tcp_write},
      {"nativeGvisorTcpCloseWrite", "(J)I", (void *)native_gvisor_tcp_close_write},
      {"nativeGvisorTcpClose", "(J)V", (void *)native_gvisor_tcp_close},
      {"nativeGvisorUdpOpen", "(JI)J", (void *)native_gvisor_udp_open},
      {"nativeGvisorUdpSendTo", "(JLjava/lang/String;I[BIII)I", (void *)native_gvisor_udp_send_to},
      {"nativeGvisorUdpRecvFrom", "(J[B[Ljava/lang/String;[II)I", (void *)native_gvisor_udp_recv_from},
      {"nativeGvisorUdpClose", "(J)I", (void *)native_gvisor_udp_close},
      {"nativeGvisorStats", "()[J", (void *)native_gvisor_stats},
      {"nativeGvisorOpenDiagnostics", "(J)Ljava/lang/String;", (void *)native_gvisor_open_diagnostics},
      {"nativeSetVpnDnsInterceptIpv4", "(Ljava/lang/String;)I", (void *)native_set_vpn_dns_intercept_ipv4},
      {"nativeSetVpnDnsInterceptIpv6", "(Ljava/lang/String;)I", (void *)native_set_vpn_dns_intercept_ipv6},
      {"nativeReadVpnDnsQuery", "(I)[B", (void *)native_read_vpn_dns_query},
      {"nativeQueueVpnDnsResponse", "([B)I", (void *)native_queue_vpn_dns_response},
      {"nativeStopTunnel", "()V", (void *)native_stop_tunnel},
      {"nativeCloseNegotiatedSession", "()V", (void *)native_close_negotiated_session},
      {"nativeProbeRootAccess", "(I)Z", (void *)native_probe_root_access},
  };
  jclass bridge_class = (*env)->FindClass(env, VPN_BRIDGE_CLASS);
  if (bridge_class == NULL) {
    (*env)->ExceptionClear(env);
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "JNI_OnLoad: could not find %s", VPN_BRIDGE_CLASS);
    return -1;
  }
  if ((*env)->RegisterNatives(env, bridge_class, methods, (jint)(sizeof(methods) / sizeof(methods[0]))) != JNI_OK) {
    (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, bridge_class);
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "JNI_OnLoad: RegisterNatives failed for %s", VPN_BRIDGE_CLASS);
    return -1;
  }
  (*env)->DeleteLocalRef(env, bridge_class);
  return 0;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  (void)reserved;
  signal(SIGPIPE, SIG_IGN);
  JNIEnv *env = NULL;
  if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "JNI_OnLoad: GetEnv failed");
    return JNI_ERR;
  }
  engine_set_java_vm(vm);
  if (engine_jni_init(env) != 0) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "JNI_OnLoad: engine_jni_init failed");
    return JNI_ERR;
  }
  if (register_vpn_bridge(env) != 0) {
    engine_jni_cleanup(env);
    return JNI_ERR;
  }
  return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
  (void)reserved;
  JNIEnv *env = NULL;
  if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK && env != NULL) {
    engine_jni_cleanup(env);
  }
  engine_set_java_vm(NULL);
}
