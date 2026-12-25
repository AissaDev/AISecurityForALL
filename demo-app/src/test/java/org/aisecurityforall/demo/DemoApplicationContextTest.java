package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(classes = DemoApplication.class)
class DemoApplicationContextTest {
    @Test
    void springApplicationContextStarts() {
        // Verifies the complete Spring bean graph, not only isolated controller units.
    }
}
