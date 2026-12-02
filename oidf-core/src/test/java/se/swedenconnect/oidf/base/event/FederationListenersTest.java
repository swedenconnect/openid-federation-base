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
package se.swedenconnect.oidf.base.event;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FederationListeners}.
 *
 * @author Martin Lindström
 */
class FederationListenersTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  @Test
  void publishToTheListenersOfAnInterface() {
    final FederationListeners listeners = new FederationListeners();
    final List<String> calls = new ArrayList<>();
    listeners.add(FirstListener.class, event -> calls.add("a " + event.getName()));
    listeners.add(FirstListener.class, event -> calls.add("b " + event.getName()));
    listeners.add(SecondListener.class, event -> calls.add("second"));

    listeners.publish(FirstListener.class, () -> new TestEvent(NOW), FirstListener::onTest);
    assertThat(calls).containsExactly("a test_event", "b test_event");
    assertThat(listeners.hasListeners(FirstListener.class)).isTrue();
    assertThat(listeners.hasListeners(ThirdListener.class)).isFalse();
  }

  @Test
  void eventOnlyBuiltWithListeners() {
    final FederationListeners listeners = new FederationListeners();
    final AtomicInteger built = new AtomicInteger();
    listeners.publish(FirstListener.class, () -> {
      built.incrementAndGet();
      return new TestEvent(NOW);
    }, FirstListener::onTest);
    assertThat(built).hasValue(0);
  }

  @Test
  void failingListenerDoesNotStopTheOthers() {
    final FederationListeners listeners = new FederationListeners();
    final List<String> calls = new ArrayList<>();
    listeners.add(FirstListener.class, event -> {
      throw new IllegalStateException("broken");
    });
    listeners.add(FirstListener.class, event -> calls.add("called"));
    listeners.publish(FirstListener.class, () -> new TestEvent(NOW), FirstListener::onTest);
    assertThat(calls).containsExactly("called");
  }

  @Test
  void registerForEveryInterface() {
    final FederationListeners listeners = new FederationListeners();
    final Both both = new Both();
    assertThat(listeners.register(both)).isSameAs(listeners);
    listeners.publish(FirstListener.class, () -> new TestEvent(NOW), FirstListener::onTest);
    listeners.publish(SecondListener.class, () -> new TestEvent(NOW), SecondListener::onOther);
    assertThat(both.calls).isEqualTo(2);

    assertThat(listeners.remove(both)).isTrue();
    assertThat(listeners.remove(both)).isFalse();
    assertThat(listeners.hasListeners(FirstListener.class)).isFalse();

    assertThatThrownBy(() -> listeners.register(new FederationListener() {
    })).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> listeners.add(FederationListener.class, new FederationListener() {
    })).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void event() {
    final TestEvent event = new TestEvent(NOW);
    assertThat(event.getTime()).isEqualTo(NOW);
    assertThat(event).hasToString("test_event[" + NOW + "]");
  }

  interface FirstListener extends FederationListener {
    void onTest(TestEvent event);
  }

  interface SecondListener extends FederationListener {
    void onOther(TestEvent event);
  }

  interface ThirdListener extends FederationListener {
  }

  static class Both implements FirstListener, SecondListener {

    private int calls;

    @Override
    public void onTest(final TestEvent event) {
      this.calls++;
    }

    @Override
    public void onOther(final TestEvent event) {
      this.calls++;
    }
  }

  static class TestEvent extends FederationEvent {

    TestEvent(final Instant time) {
      super(time);
    }

    @Override
    public @NonNull String getName() {
      return "test_event";
    }
  }

}
