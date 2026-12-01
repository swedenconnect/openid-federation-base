/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidf.base.trust.registry;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.trust.TestFederation;

import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.registry.TestPeers.LEAF;

/**
 * Test cases for {@link InMemoryPeerStore}.
 *
 * @author Martin Lindström
 */
class InMemoryPeerStoreTest {

  private final MovableClock clock = new MovableClock();

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryPeerStore<String> store = new InMemoryPeerStore<>(this.clockSettings);

  private final TestFederation federation = TestPeers.federation();

  @TempDir
  private Path directory;

  @Test
  void updateGetAndRemove() throws Exception {
    final PeerRecord<String> peer = TestPeers.valid(TestPeers.resolveLocally(this.federation), "data");
    assertThat(this.store.get(id(LEAF))).isNull();
    assertThat(this.store.update(id(LEAF), current -> {
      assertThat(current).isNull();
      return peer;
    })).isSameAs(peer);
    assertThat(this.store.get(id(LEAF))).isSameAs(peer);
    assertThat(this.store.getEntityIds()).containsExactly(id(LEAF));

    this.store.update(id(LEAF), current -> {
      assertThat(current).isSameAs(peer);
      return current;
    });
    this.store.remove(id(LEAF));
    assertThat(this.store.get(id(LEAF))).isNull();
    assertThat(this.store.size()).isZero();
    this.store.remove(id(LEAF));

    assertThatThrownBy(() -> this.store.update(id("https://other.example.com"), current -> peer))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void removableRecordIsRemoved() {
    this.store.update(id(LEAF), current -> TestPeers.notFound(id(LEAF), NOW.plusSeconds(300)));
    this.clock.advance(Duration.ofSeconds(299));
    assertThat(this.store.get(id(LEAF))).isNotNull();
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.store.get(id(LEAF))).isNull();
    assertThat(this.store.size()).isZero();

    this.store.update(id(LEAF), current -> TestPeers.notFound(id(LEAF), NOW));
    assertThat(this.store.size()).isZero();
    this.store.update(id(LEAF), current -> TestPeers.notFound(id(LEAF), NOW.plusSeconds(600)));
    this.clock.advance(Duration.ofSeconds(600));
    this.store.update(id(LEAF), current -> {
      assertThat(current).isNull();
      return null;
    });
  }

  @Test
  void notFoundRecordsAreLimited() throws Exception {
    final InMemoryPeerStore<String> small = new InMemoryPeerStore<>(2, null, null, this.clockSettings);
    final PeerRecord<String> valid = TestPeers.valid(TestPeers.resolveLocally(this.federation), null);
    small.update(id(LEAF), current -> valid);
    for (final String name : new String[] { "a", "b", "c" }) {
      final EntityID entityId = id("https://%s.example.com".formatted(name));
      small.update(entityId, current -> TestPeers.notFound(entityId, NOW.plusSeconds(300)));
    }
    assertThat(small.get(id("https://a.example.com"))).isNull();
    assertThat(small.get(id("https://b.example.com"))).isNotNull();
    assertThat(small.get(id("https://c.example.com"))).isNotNull();
    assertThat(small.get(id(LEAF))).isSameAs(valid);

    small.update(id("https://b.example.com"), current -> TestPeers.rejected(id("https://b.example.com"),
        NOW.plusSeconds(300)));
    final EntityID d = id("https://d.example.com");
    small.update(d, current -> TestPeers.notFound(d, NOW.plusSeconds(300)));
    assertThat(small.get(id("https://b.example.com"))).isNotNull();
    assertThat(small.get(id("https://c.example.com"))).isNotNull();

    assertThatThrownBy(() -> new InMemoryPeerStore<String>(0, null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void concurrentUpdatesAreNotLost() throws Exception {
    this.store.update(id(LEAF), current -> TestPeers.notFound(id(LEAF), NOW.plusSeconds(300)));
    final CountDownLatch done = new CountDownLatch(100);
    try (final ExecutorService executor = Executors.newFixedThreadPool(8)) {
      for (int i = 0; i < 100; i++) {
        executor.execute(() -> {
          this.store.update(id(LEAF), current -> TestPeers.notFound(id(LEAF),
              Objects.requireNonNull(Objects.requireNonNull(current).getRemovalTime()).plusSeconds(1)));
          done.countDown();
        });
      }
      assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
    }
    assertThat(Objects.requireNonNull(this.store.get(id(LEAF))).getRemovalTime()).isEqualTo(NOW.plusSeconds(400));
  }

  @Test
  void file() throws Exception {
    final Path file = this.directory.resolve("peers").resolve("peers.json");
    final PeerDataCodec<String> codec = new PeerDataCodec<>() {
      @Override
      public @NonNull String encode(final @NonNull String data) {
        return data;
      }

      @Override
      public @NonNull String decode(final @NonNull String text) {
        return text;
      }
    };
    final PeerRecord<String> valid = TestPeers.valid(TestPeers.resolveLocally(this.federation), "data");
    final InMemoryPeerStore<String> withFile = new InMemoryPeerStore<>(null, file, codec, this.clockSettings);
    withFile.flush();
    assertThat(file).doesNotExist();
    withFile.update(id(LEAF), current -> valid);
    final EntityID shortLived = id("https://short.example.com");
    withFile.update(shortLived, current -> TestPeers.notFound(shortLived, NOW.plusSeconds(60)));
    withFile.close();
    assertThat(file).exists();

    this.clock.advance(Duration.ofSeconds(60));
    final InMemoryPeerStore<String> read = new InMemoryPeerStore<>(null, file, codec, this.clockSettings);
    assertThat(read.getEntityIds()).containsExactly(id(LEAF));
    assertThat(Objects.requireNonNull(read.get(id(LEAF))).getData()).isEqualTo("data");
  }

  @Test
  void unreadableFile() throws Exception {
    final Path file = this.directory.resolve("peers.json");
    Files.writeString(file, "not json");
    assertThat(new InMemoryPeerStore<String>(null, file, null, this.clockSettings).size()).isZero();

    Files.writeString(file, "{\"records\":[{\"entity_id\":\"" + LEAF + "\"}]}");
    assertThat(new InMemoryPeerStore<String>(null, file, null, this.clockSettings).size()).isZero();

    Files.writeString(file, "{}");
    assertThat(new InMemoryPeerStore<String>(null, file, null, this.clockSettings).size()).isZero();

    final Path directoryAsFile = this.directory.resolve("directory");
    Files.createDirectories(directoryAsFile);
    assertThatThrownBy(() -> new InMemoryPeerStore<String>(null, directoryAsFile, null, this.clockSettings))
        .isInstanceOf(UncheckedIOException.class);
  }

  /**
   * A clock that stands still until it is moved forward.
   */
  private static final class MovableClock extends Clock {

    private Instant now = NOW;

    void advance(final Duration duration) {
      this.now = this.now.plus(duration);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(final ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return this.now;
    }
  }

}
