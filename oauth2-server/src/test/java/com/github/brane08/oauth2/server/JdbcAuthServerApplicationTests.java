package com.github.brane08.oauth2.server;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
@Import(TestInfra.class)
class JdbcAuthServerApplicationTests {

    @Test
    void contextLoads() {
    }
}
