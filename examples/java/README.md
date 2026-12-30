# examples/java

Rúnar contracts written in Java. Each contract lives in its own
subdirectory with a `.runar.java` extension and a JUnit 5 test class.

## Status

The contracts live under `src/main/java/runar/examples/`, one directory per
example, and the JUnit tests under `src/test/java/runar/examples/`. The set of
examples is whatever those directories hold.

## Build & Test

```bash
cd examples/java
./gradlew build     # compiles against packages/runar-java
./gradlew test      # runs JUnit 5
```

The `.runar.java` files compile with `javac` directly. The Rúnar compilers read
the same files for AST extraction.
