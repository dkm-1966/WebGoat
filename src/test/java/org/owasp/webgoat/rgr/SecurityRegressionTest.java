/*
 * Регресійні тести безпеки (РГР, варіант 9 — OWASP WebGoat).
 * Кожен тест фіксує БЕЗПЕЧНУ поведінку: він НЕ проходить на вразливому baseline
 * (тег/коміт до виправлень) і проходить після застосування патчів.
 */
package org.owasp.webgoat.rgr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.lessons.authbypass.AccountVerificationHelper;
import org.owasp.webgoat.lessons.hijacksession.cas.Authentication;
import org.owasp.webgoat.lessons.hijacksession.cas.HijackSessionAuthenticationProvider;
import org.owasp.webgoat.lessons.jwt.JWTVotesEndpoint;
import org.owasp.webgoat.lessons.spoofcookie.encoders.EncDec;

class SecurityRegressionTest {

  private static String b64url(String s) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
  }

  // V-01 CWE-287/288
  @Test
  @DisplayName("V-01: обхід верифікації перейменованими полями відхиляється")
  void authBypassRejected() {
    AccountVerificationHelper helper = new AccountVerificationHelper();
    HashMap<String, String> attack = new HashMap<>();
    attack.put("secQuestion2", "aaa");
    attack.put("secQuestion3", "bbb");
    assertFalse(helper.verifyAccount(1223445, attack));
  }

  @Test
  @DisplayName("V-01: правильні відповіді приймаються (штатний шлях працює)")
  void authValidAccepted() {
    AccountVerificationHelper helper = new AccountVerificationHelper();
    HashMap<String, String> ok = new HashMap<>();
    ok.put("secQuestion0", "Dr. Watson");
    ok.put("secQuestion1", "Baker Street");
    assertTrue(helper.verifyAccount(1223445, ok));
  }

  // V-02 CWE-347
  @Test
  @DisplayName("V-02: непідписаний токен alg:none відхиляється")
  void jwtNoneRejected() {
    String forged = b64url("{\"alg\":\"none\"}") + "." + b64url("{\"admin\":\"true\",\"user\":\"Tom\"}") + ".";
    AttackResult result = new JWTVotesEndpoint(new ObjectMapper()).resetVotes(forged);
    assertFalse(result.assignmentSolved());
  }

  // V-04 CWE-330
  @Test
  @DisplayName("V-04: ідентифікатор сесії непередбачуваний")
  void sessionIdUnpredictable() {
    HijackSessionAuthenticationProvider provider = new HijackSessionAuthenticationProvider();
    Authentication a1 = provider.authenticate(null);
    Authentication a2 = provider.authenticate(null);
    assertNotEquals(a1.getId(), a2.getId());
    assertFalse(a1.getId().matches("\\d+-\\d+"), "не повинно бути формату лічильник-час");
    assertTrue(a1.getId().matches("[0-9a-f]{32}"), "має бути 128-бітне випадкове значення");
  }

  // V-05 CWE-565
  @Test
  @DisplayName("V-05: cookie з невірним підписом відхиляється, штатний — працює")
  void spoofCookieRejected() {
    String valid = EncDec.encode("webgoat");
    assertEquals("webgoat", EncDec.decode(valid));
    String tampered = b64url("tom") + "." + valid.split("\\.")[1];
    assertThrows(IllegalArgumentException.class, () -> EncDec.decode(tampered));
  }
}
