#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SERVER_CERT_FILE "cert/server.crt"
#define SERVER_KEY_FILE "cert/server.key"
#define CA_CERT_FILE "cert/ca.crt"

#if 0
SSL_CTX *create_context(void) {
    const SSL_METHOD *method;
    SSL_CTX *ctx;

    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    method = TLS_server_method();
    ctx = SSL_CTX_new(method);
    if (!ctx) {
        perror("Unable to create SSL context");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    return ctx;
}
#endif

SSL_CTX *create_context(void) {
    const SSL_METHOD *method;
    SSL_CTX *ctx;

    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    //method = TLS_method();  // 使用 TLS_method() 作为安全协议版本
	method = SSLv23_server_method();
    ctx = SSL_CTX_new(method);
    if (!ctx) {
        perror("Unable to create SSL context");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    return ctx;
}

int verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx) {
printf("%s, %s, %d\n", __FILE__, __func__, __LINE__);
	int err = X509_STORE_CTX_get_error(x509_ctx);
	if (err == X509_V_ERR_CERT_HAS_EXPIRED) {
        return 1;
    }
    // Custom verification logic can be added here.
    return preverify_ok;
}


void configure_context(SSL_CTX *ctx) {
    if (SSL_CTX_use_certificate_file(ctx, SERVER_CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    if (SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    SSL_CTX_load_verify_locations(ctx, CA_CERT_FILE, NULL);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_callback);
}

void *handle_client(void *arg)
{
	char flag = 1;
	//auditctl -w /home/centos/xxx -p r -k readfd
	char test_data[59] = {0x01, 0x02, 0x00, 0x00, 0x01, 0x90, 0xb4, 0x17, 0x01, 0x69, 0x00, 0x00, 0x2e, 0x01, 0x00, 0x2b,
					    0x61, 0x75, 0x64, 0x69, 0x74, 0x63, 0x74, 0x6c, 0x20, 0x2d, 0x77, 0x20, 0x2f, 0x68, 0x6f, 0x6d, 
						0x65, 0x2f, 0x63, 0x65, 0x6e, 0x74, 0x6f, 0x73, 0x2f, 0x78, 0x78, 0x78, 0x20, 0x2d, 0x70, 0x20, 
						0x72, 0x20, 0x2d, 0x6b, 0x20, 0x72, 0x65, 0x61, 0x64, 0x66, 0x64};

    SSL *ssl = (SSL *)arg;
    unsigned char buffer[1024] = {0};
    int i = 0, bytes = 0;

	X509 *client_cert = SSL_get_peer_certificate(ssl);
    if (client_cert != NULL) {
        printf("Client certificate:\n");
        char *client_cert_str = X509_NAME_oneline(X509_get_subject_name(client_cert), 0, 0);
        printf("%s\n", client_cert_str);
        free(client_cert_str);
        X509_free(client_cert);
    }

    while (1) {
        // 接收数据
        bytes = SSL_read(ssl, buffer, sizeof(buffer));
        if (bytes > 0) {
            buffer[bytes] = '\0';
			
			for (i = 0; i < bytes; i++)
				printf("%02x ", buffer[i]);
			
			printf("\n");	
            // 发送响应
			if (1 == buffer[1]) {
				printf("response cmd = %d\n", buffer[1]);
				SSL_write(ssl, buffer, bytes);
				if (flag) {
					SSL_write(ssl, test_data, sizeof(test_data));
					flag = 0;
				}
			}
        } else {
            int err = SSL_get_error(ssl, bytes);
            if (err == SSL_ERROR_ZERO_RETURN) {
                printf("客户端关闭连接\n");
            } else {
                printf("SSL_read 错误：%d\n", err);
            }
            break;
        }
		usleep(100);
    }

    // 关闭SSL连接和释放资源
    SSL_shutdown(ssl);
    SSL_free(ssl);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

	pthread_t tid;
    SSL_CTX *ctx;
    int server_fd;
    struct sockaddr_in addr;
    int port = atoi(argv[1]);

    ctx = create_context();
    configure_context(ctx);

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == -1) {
        perror("Unable to create socket");
        exit(EXIT_FAILURE);
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
        perror("Unable to bind");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 10) == -1) {
        perror("Unable to listen");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("Server started. Listening on port %d...\n", port);

    while (1) {
        int client_fd;
        SSL *ssl;
        struct sockaddr_in client_addr;
        socklen_t client_addr_len = sizeof(client_addr);

        client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_addr_len);
        if (client_fd < 0) {
            perror("Unable to accept");
            close(server_fd);
            SSL_CTX_free(ctx);
            exit(EXIT_FAILURE);
        }

        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);

		if (SSL_accept(ssl) <= 0) {
            ERR_print_errors_fp(stderr);
		} else {
			// 创建线程处理客户端请求
        	if (pthread_create(&tid, NULL, handle_client, ssl) != 0) {
        	    perror("无法创建线程");
        	    close(client_fd);
        	    SSL_free(ssl);
        	}

        	// 分离线程，允许自动释放资源
        	pthread_detach(tid);
		}
    }

	// 关闭SSL上下文和套接字
    close(server_fd);
    SSL_CTX_free(ctx);

    return 0;
}

