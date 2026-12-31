package runar.lang.sdk;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1758: {@link BRC100Wallet} requires implementations to be thread-safe, and
 * {@link MockBRC100Wallet} counted signatures in an unguarded HashMap.
 *
 * <p>Proves: no count is lost when eight threads sign while another registers
 * keys and reads {@code signers()}. A race can pass by luck, so a green run is
 * weaker evidence than the synchronized blocks themselves.
 * Does not prove: anything about a real wallet.
 */
class F1758MockWalletThreadsTest {

    private static final int THREADS = 8;
    private static final int PER_THREAD = 150;

    @Test
    void concurrentUseLosesNoCount() throws Exception {
        LocalSigner key = new LocalSigner("18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        MockBRC100Wallet wallet = new MockBRC100Wallet().register("m/0", key);
        ExecutorService pool = Executors.newFixedThreadPool(THREADS + 1);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> done = new ArrayList<>();
        try {
            for (int t = 0; t < THREADS; t++) {
                done.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < PER_THREAD; i++) wallet.sign(new byte[32], "m/0");
                    return null;
                }));
            }
            done.add(pool.submit(() -> {
                start.await();
                for (int i = 1; i <= 2_000; i++) {
                    wallet.register("m/" + i, key);
                    if (i % 50 == 0) wallet.signers().forEach((path, signer) -> assertNotNull(signer));
                }
                return null;
            }));
            start.countDown();
            for (Future<?> f : done) f.get();
        } finally {
            pool.shutdownNow();
        }
        assertEquals(THREADS * PER_THREAD, wallet.signCount("m/0"));
        assertEquals(2_001, wallet.signers().size());
    }
}
