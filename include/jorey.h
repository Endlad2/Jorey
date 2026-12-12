#ifndef JOREY_H
#define JOREY_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct JoreyClient JoreyClient;

/* Starts the local proxy and returns a handle, or NULL on error. */
JoreyClient *jorey_client_start(const char *config_json);

/* Stops the proxy and consumes its handle. Accepts NULL. */
void jorey_client_stop(JoreyClient *client);

#ifdef __cplusplus
}
#endif

#endif
