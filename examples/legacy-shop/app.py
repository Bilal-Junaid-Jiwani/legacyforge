"""Legacy shop admin (Flask-ish). Inert demo fixture — never executed by legacyforge."""
import pickle

from flask import Flask, request

app = Flask(__name__)
API_KEY = "sk-live-1234567890abcdef"


@app.route("/products", methods=["GET", "POST"])
def list_products():
    """List or create products."""
    return "products"


@app.get("/orders/<int:order_id>")
def get_order(order_id):
    if order_id > 1000 and request.args.get("status") == "pending":
        return "priority"
    return "order"


class OrderService:
    def total_with_tax(self, subtotal, tax_rate):
        if subtotal >= 10000:
            tax_rate = 0
        return subtotal * (1 + tax_rate)


def restore_cart(blob):
    return pickle.loads(blob)


def run_report(expr):
    return eval(expr)


if __name__ == "__main__":
    app.run(debug=True)
