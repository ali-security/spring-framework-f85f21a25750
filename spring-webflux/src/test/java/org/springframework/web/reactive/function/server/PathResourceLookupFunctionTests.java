/*
 * Copyright 2002-2020 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.reactive.function.server;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpMethod;
import org.springframework.web.testfixture.http.server.reactive.MockServerHttpRequest;
import org.springframework.web.testfixture.server.MockServerWebExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * @author Arjen Poutsma
 */
public class PathResourceLookupFunctionTests {

	@Test
	public void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction
				function = new PathResourceLookupFunction("/resources/**", location);
		MockServerHttpRequest mockRequest = MockServerHttpRequest.get("https://localhost/resources/response.txt").build();
		ServerRequest request = new DefaultServerRequest(MockServerWebExchange.from(mockRequest), Collections.emptyList());
		Mono<Resource> result = function.apply(request);

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return expected.equals(resource.getFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

	@Test
	public void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		MockServerHttpRequest mockRequest = MockServerHttpRequest.get("https://localhost/resources/child/response.txt").build();
		ServerRequest request = new DefaultServerRequest(MockServerWebExchange.from(mockRequest), Collections.emptyList());
		Mono<Resource> result = function.apply(request);
		String path = "org/springframework/web/reactive/function/server/child/response.txt";
		File expected = new ClassPathResource(path).getFile();
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return expected.equals(resource.getFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

	@Test
	public void notFound() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		MockServerHttpRequest mockRequest = MockServerHttpRequest.get("https://example.com").build();
		ServerRequest request = new DefaultServerRequest(MockServerWebExchange.from(mockRequest), Collections.emptyList());
		Mono<Resource> result = function.apply(request);
		StepVerifier.create(result)
				.expectComplete()
				.verify();
	}

	@Test  // gh-33689
	public void encodedPathWithinLocation() throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		Mono<Resource> result = function.apply(initRequest("/resources/response.txt"));

		File expected = new ClassPathResource("child/response.txt", getClass()).getFile().getCanonicalFile();
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return expected.equals(resource.getFile().getCanonicalFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

	@ParameterizedTest  // gh-33689
	@ValueSource(strings = {
			"..%2Fresponse.txt",
			"%2E%2E%2Fresponse.txt",
			"test%2F..%2F..%2Fresponse.txt",
			"..%252Fresponse.txt",
			"%252E%252E%252Fresponse.txt",
			"%2E%2E%252Fresponse.txt",
			"%2F%2F%2E%2E%2F%2F%2E%2E%2Fserver%2Fresponse.txt"
	})
	public void encodedTraversalPathIsRejected(String requestPath) throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		Mono<Resource> result = function.apply(initRequest("/resources/" + requestPath));

		StepVerifier.create(result).expectComplete().verify();
	}

	@ParameterizedTest  // CVE-2024-38819
	@ValueSource(strings = {
			"link/%2e%2e/secret.txt",
			"link/%2E%2E/secret.txt",
			"link%2F..%2Fsecret.txt",
			"link/../secret.txt"
	})
	public void traversalThroughSymbolicLinkIsRejected(String requestPath, @TempDir Path tempDir) throws Exception {
		Resource location = symbolicLinkLocation(tempDir);
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);

		// Resources reachable through the link within the location are still served
		StepVerifier.create(function.apply(initRequest("/resources/link/inside.txt")))
				.expectNextCount(1)
				.expectComplete()
				.verify();

		// "link/.." resolves outside the location on the file system
		StepVerifier.create(function.apply(initRequest("/resources/" + requestPath)))
				.expectComplete()
				.verify();
	}

	@Test  // CVE-2026-41843
	public void protectedDirectoryIsRejectedRegardlessOfCase(@TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("public"));
		Files.write(locationDir.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));
		Path webInf = Files.createDirectory(locationDir.resolve("web-inf"));
		Files.write(webInf.resolve("web.xml"), "secret".getBytes(StandardCharsets.UTF_8));
		Path metaInf = Files.createDirectory(locationDir.resolve("meta-inf"));
		Files.write(metaInf.resolve("MANIFEST.MF"), "secret".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		// A legitimate resource under the location is still served
		StepVerifier.create(function.apply(initRequest("/resources/response.txt")))
				.expectNextCount(1)
				.expectComplete()
				.verify();

		// Lower/mixed case variants of the protected directories must be rejected
		expectEmpty(function, "/resources/web-inf/web.xml");
		expectEmpty(function, "/resources/Web-Inf/web.xml");
		expectEmpty(function, "/resources/meta-inf/MANIFEST.MF");
		expectEmpty(function, "/resources/Meta-Inf/MANIFEST.MF");

		// ... including encoded variants
		expectEmpty(function, "/resources/%77eb-inf/web.xml");
		expectEmpty(function, "/resources/%6Deta-inf/MANIFEST.MF");
	}

	private static void expectEmpty(PathResourceLookupFunction function, String requestUri) {
		StepVerifier.create(function.apply(initRequest(requestUri)))
				.expectComplete()
				.verify();
	}

	/**
	 * Create {@code <tempDir>/static/} as location, with {@code static/link}
	 * pointing to {@code <tempDir>/other/}, so that {@code static/link/../secret.txt}
	 * resolves to {@code <tempDir>/secret.txt}, outside of the location.
	 */
	private static Resource symbolicLinkLocation(Path tempDir) throws IOException {
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path otherDir = Files.createDirectory(tempDir.resolve("other"));
		Files.write(otherDir.resolve("inside.txt"), "inside".getBytes(StandardCharsets.UTF_8));
		Path staticDir = Files.createDirectory(tempDir.resolve("static"));
		try {
			Files.createSymbolicLink(staticDir.resolve("link"), otherDir);
		}
		catch (IOException | UnsupportedOperationException ex) {
			assumeTrue(false, "Symbolic links not supported: " + ex);
		}
		assertThat(Files.exists(staticDir.resolve("link").resolve("../secret.txt"))).isTrue();
		return new FileSystemResource(staticDir.toString() + "/");
	}

	private static Resource fileSystemLocation() throws Exception {
		File dir = new ClassPathResource("org/springframework/web/reactive/function/server/child/").getFile();
		return new FileSystemResource(dir.getPath() + "/");
	}

	private static ServerRequest initRequest(String requestUri) {
		// Use the URI variant: the String variant re-encodes, and these tests rely on the raw path
		MockServerHttpRequest mockRequest =
				MockServerHttpRequest.method(HttpMethod.GET, URI.create("https://localhost" + requestUri)).build();
		return new DefaultServerRequest(MockServerWebExchange.from(mockRequest), Collections.emptyList());
	}

	@Test
	public void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Mono<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/reactive/function/server/"));

		Function<ServerRequest, Mono<Resource>> customLookupFunction =
				lookupFunction.andThen(resourceMono -> resourceMono
								.switchIfEmpty(Mono.just(defaultResource)));

		MockServerHttpRequest mockRequest = MockServerHttpRequest.get("https://localhost/resources/foo").build();
		ServerRequest request = new DefaultServerRequest(MockServerWebExchange.from(mockRequest), Collections.emptyList());

		Mono<Resource> result = customLookupFunction.apply(request);
		StepVerifier.create(result)
				.expectNextMatches(resource -> {
					try {
						return defaultResource.getFile().equals(resource.getFile());
					}
					catch (IOException ex) {
						return false;
					}
				})
				.expectComplete()
				.verify();
	}

}
