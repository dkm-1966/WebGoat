/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.spoofcookie.encoders;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.apache.commons.lang3.RandomStringUtils;
import org.springframework.security.crypto.codec.Hex;

public class EncDec {

  // [FIX CWE-565] Значення підписується HMAC-SHA256; підробити без ключа неможливо.
  private static final byte[] KEY = resolveKey();
  private static final java.util.Base64.Encoder B64 =
      java.util.Base64.getUrlEncoder().withoutPadding();
  private static final java.util.Base64.Decoder B64D = java.util.Base64.getUrlDecoder();

  private EncDec() {}

  private static byte[] resolveKey() {
    String env = System.getenv("WEBGOAT_COOKIE_KEY");
    if (env != null && !env.isBlank()) {
      return env.getBytes(StandardCharsets.UTF_8);
    }
    byte[] k = new byte[32];
    new java.security.SecureRandom().nextBytes(k);
    return k;
  }

  private static String hmac(String data) {
    try {
      javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
      mac.init(new javax.crypto.spec.SecretKeySpec(KEY, "HmacSHA256"));
      return B64.encodeToString(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  public static String encode(final String value) {
    if (value == null) {
      return null;
    }
    String payload = B64.encodeToString(value.toLowerCase().getBytes(StandardCharsets.UTF_8));
    return payload + "." + hmac(payload);
  }

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    if (encodedValue == null) {
      return null;
    }
    String[] parts = encodedValue.split("\\.", 2);
    if (parts.length != 2
        || !java.security.MessageDigest.isEqual(
            hmac(parts[0]).getBytes(StandardCharsets.UTF_8),
            parts[1].getBytes(StandardCharsets.UTF_8))) {
      throw new IllegalArgumentException("Невірний підпис cookie");
    }
    return new String(B64D.decode(parts[0]), StandardCharsets.UTF_8);
  }
}
