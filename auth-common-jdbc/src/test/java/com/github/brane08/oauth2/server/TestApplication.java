package com.github.brane08.oauth2.server;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.data.jdbc.repository.config.EnableJdbcRepositories;

/** Test-only bootstrap: this module is a library and has no application class of its own. */
@SpringBootApplication
@EnableJdbcRepositories(basePackages = "com.github.brane08.oauth2.server.repository")
class TestApplication {
}
