/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.challenges;

import static java.sql.ResultSet.CONCUR_READ_ONLY;
import static java.sql.ResultSet.TYPE_SCROLL_INSENSITIVE;

import java.io.StringReader;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.owasp.webgoat.container.LessonDataSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.view.RedirectView;
import org.xml.sax.InputSource;

@RestController
public class CodeQLVulnerableEndpoints {

  private final LessonDataSource dataSource;

  public CodeQLVulnerableEndpoints(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @GetMapping("/CodeQLLab/critical/exec")
  public ResponseEntity<String> commandInjection(@RequestParam String command) {
    try {
      Process process = Runtime.getRuntime().exec(command);
      return ResponseEntity.ok("Executed: " + command + " (pid=" + process.pid() + ")");
    } catch (Exception e) {
      return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(e.getMessage());
    }
  }

  @PostMapping("/CodeQLLab/critical/xxe")
  public ResponseEntity<String> xxe(@RequestParam String xml) {
    try {
      DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
      DocumentBuilder db = dbf.newDocumentBuilder();
      var document = db.parse(new InputSource(new StringReader(xml)));
      return ResponseEntity.ok(document.getDocumentElement().getTextContent());
    } catch (Exception e) {
      return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(e.getMessage());
    }
  }

  @GetMapping("/CodeQLLab/high/sqli")
  public ResponseEntity<String> sqlInjection(@RequestParam String accountName) {
    String query =
        "SELECT userid, first_name, last_name FROM employees WHERE userid = "
            + "(SELECT userid FROM employees WHERE first_name = '"
            + accountName
            + "')";

    try (Connection connection = dataSource.getConnection();
        Statement statement = connection.createStatement(TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY);
        ResultSet resultSet = statement.executeQuery(query)) {
      if (resultSet.first()) {
        return ResponseEntity.ok(resultSet.getString("first_name") + " " + resultSet.getString("last_name"));
      }
      return ResponseEntity.ok("No user found");
    } catch (Exception e) {
      return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(e.getMessage());
    }
  }

  @GetMapping(value = "/CodeQLLab/medium/xss", produces = MediaType.TEXT_HTML_VALUE)
  public String reflectedXss(@RequestParam String message) {
    return "<html><body><h2>User message</h2><div>" + message + "</div></body></html>";
  }

  @GetMapping("/CodeQLLab/low/redirect")
  public RedirectView openRedirect(@RequestParam String next) {
    return new RedirectView(next);
  }
}
